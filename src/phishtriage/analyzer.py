"""Parse an email and run all rules to produce a Report."""

from __future__ import annotations

import email
import re
from dataclasses import dataclass, field, asdict
from email import policy
from email.message import EmailMessage
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path

from . import rules
from .rules import Finding


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str]] = []
        self._href: str | None = None
        self._text: list[str] = []
        self.text_parts: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        self.text_parts.append(data)
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href:
            self.links.append(("".join(self._text).strip(), self._href))
            self._href = None


@dataclass
class Report:
    subject: str
    sender: str
    score: int
    verdict: str
    findings: list[Finding] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    attachments: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    def to_text(self) -> str:
        icon = {"LOW": "🟢", "MEDIUM": "🟡", "HIGH": "🔴"}[self.verdict]
        lines = [
            f"Subject : {self.subject}",
            f"From    : {self.sender}",
            f"Score   : {self.score}/100  {icon} {self.verdict} RISK",
            "",
        ]
        if self.findings:
            lines.append("Findings:")
            for f in sorted(self.findings, key=lambda x: -x.points):
                lines.append(f"  [+{f.points:>2}] {f.rule}: {f.detail}")
        else:
            lines.append("No suspicious indicators found.")
        if self.links:
            lines += ["", f"Links found ({len(self.links)}):"] + [f"  - {u}" for u in self.links[:10]]
        if self.attachments:
            lines += ["", "Attachments:"] + [f"  - {a}" for a in self.attachments]
        lines += ["", "Note: heuristic triage only. Verify with a human analyst before acting."]
        return "\n".join(lines)


def verdict_for(score: int) -> str:
    if score >= 55:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


def _extract_body(msg: EmailMessage) -> tuple[str, list[tuple[str, str]]]:
    plain_parts: list[str] = []
    links: list[tuple[str, str]] = []
    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except Exception:
            continue
        if not isinstance(content, str):
            continue
        if ctype == "text/html":
            parser = _LinkParser()
            parser.feed(content)
            links.extend(parser.links)
            plain_parts.append(" ".join(parser.text_parts))
        elif ctype == "text/plain":
            plain_parts.append(content)
            links.extend(("", u.rstrip(".,;")) for u in rules.URL_RE.findall(content))
    return "\n".join(plain_parts), links


def analyze_message(msg: EmailMessage) -> Report:
    subject = str(msg.get("Subject", "(no subject)"))
    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    _, reply_to = parseaddr(str(msg.get("Reply-To", "")))
    _, return_path = parseaddr(str(msg.get("Return-Path", "")))
    auth = " ".join(str(h) for h in msg.get_all("Authentication-Results", []))

    body, links = _extract_body(msg)
    attachments = [p.get_filename() for p in msg.walk() if p.get_filename()]

    findings: list[Finding] = []
    findings += rules.check_authentication(auth)
    findings += rules.check_sender(from_name, from_addr, reply_to, return_path)
    findings += rules.check_keywords(subject, body)
    findings += rules.check_links(links)
    findings += rules.check_attachments(attachments)

    domains = {rules.host_of(h) for _, h in links if rules.host_of(h)}
    if "@" in from_addr:
        domains.add(from_addr.split("@")[-1].lower())
    findings += rules.check_lookalike(domains)

    score = min(sum(f.points for f in findings), 100)
    return Report(
        subject=subject,
        sender=f"{from_name} <{from_addr}>".strip(),
        score=score,
        verdict=verdict_for(score),
        findings=findings,
        links=sorted({h for _, h in links}),
        attachments=attachments,
    )


def analyze_file(path: str | Path) -> Report:
    with open(path, "rb") as fh:
        msg = email.message_from_binary_file(fh, policy=policy.default)
    return analyze_message(msg)  # type: ignore[arg-type]
