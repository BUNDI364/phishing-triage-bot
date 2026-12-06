from pathlib import Path

import pytest

from phishtriage import analyze_file
from phishtriage.rules import (
    check_attachments, check_links, check_lookalike, levenshtein, registered_domain,
)

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def rule_names(report):
    return {f.rule for f in report.findings}


def test_legit_email_is_low_risk():
    r = analyze_file(SAMPLES / "legit_newsletter.eml")
    assert r.verdict == "LOW"
    assert r.score < 25


def test_paypal_phish_is_high_risk():
    r = analyze_file(SAMPLES / "phish_paypal.eml")
    assert r.verdict == "HIGH"
    names = rule_names(r)
    assert {"reply_to_mismatch", "ip_address_url", "link_text_mismatch", "dmarc_fail"} <= names
    assert "lookalike_domain" in names


def test_invoice_attachment_is_flagged():
    r = analyze_file(SAMPLES / "phish_invoice_attachment.eml")
    assert r.verdict in {"MEDIUM", "HIGH"}
    assert {"risky_attachment", "double_extension"} <= rule_names(r)


def test_score_is_capped_at_100():
    r = analyze_file(SAMPLES / "phish_paypal.eml")
    assert 0 <= r.score <= 100


@pytest.mark.parametrize("host,expected", [
    ("mail.google.com", "google.com"),
    ("www.safaricom.co.ke", "safaricom.co.ke"),
    ("example.com", "example.com"),
])
def test_registered_domain(host, expected):
    assert registered_domain(host) == expected


def test_levenshtein():
    assert levenshtein("paypal", "paypa1") == 1
    assert levenshtein("same", "same") == 0


def test_lookalike_ignores_official_domains():
    assert check_lookalike({"www.paypal.com", "accounts.google.com"}) == []


def test_lookalike_detects_typosquat():
    assert any(f.rule == "lookalike_domain" for f in check_lookalike({"paypa1.com"}))


def test_link_text_mismatch():
    f = check_links([("https://www.google.com", "https://evil.example.net/x")])
    assert any(x.rule == "link_text_mismatch" for x in f)


def test_safe_link_has_no_findings():
    assert check_links([("https://github.com", "https://github.com/dashboard")]) == []


def test_clean_attachment():
    assert check_attachments(["report.pdf", "photo.jpg"]) == []
