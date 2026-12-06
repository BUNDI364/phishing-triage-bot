"""Detection rules. Each rule returns a list of Finding objects.

Rules are intentionally simple, readable heuristics. They are meant to help a
human analyst triage an email, not to replace a real email security gateway.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

URGENCY_WORDS = [
    "urgent", "immediately", "action required", "final notice", "within 24 hours",
    "account suspended", "account will be closed", "verify your account",
    "limited time", "act now", "last warning", "unusual activity",
    "security alert", "your account has been locked",
]

CREDENTIAL_WORDS = [
    "password", "login", "log in", "sign in", "confirm your identity",
    "update your payment", "credit card", "bank details", "pin", "otp",
    "social security", "verification code",
]

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf", "ga",
}

RISKY_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".js", ".jse", ".vbs",
    ".vbe", ".wsf", ".ps1", ".jar", ".iso", ".img", ".lnk", ".hta",
    ".docm", ".xlsm", ".pptm",
}

# brand -> official registered domains
BRANDS = {
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "office.com", "live.com", "outlook.com"},
    "google": {"google.com", "gmail.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "safaricom": {"safaricom.co.ke"},
    "mpesa": {"safaricom.co.ke", "m-pesa.com"},
}

TWO_LEVEL_SUFFIXES = {"co.ke", "or.ke", "go.ke", "ac.ke", "co.uk", "com.au", "co.za", "com.ng"}

LEET_MAP = str.maketrans({"1": "l", "0": "o", "3": "e", "5": "s", "4": "a"})

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)


@dataclass
class Finding:
    rule: str
    points: int
    detail: str


# ---------- helpers ----------

def registered_domain(host: str) -> str:
    host = host.lower().strip(".")
    if is_ip(host):
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in TWO_LEVEL_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def domain_label(reg_domain: str) -> str:
    return reg_domain.split(".")[0]


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def host_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def is_ip(host: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host))


# ---------- rules ----------

def check_authentication(auth_results: str) -> list[Finding]:
    out: list[Finding] = []
    text = (auth_results or "").lower()
    if not text:
        out.append(Finding("no_auth_results", 5, "No Authentication-Results header found; sender could not be verified."))
        return out
    for mech, fail_pts in (("spf", 15), ("dkim", 15), ("dmarc", 20)):
        m = re.search(rf"{mech}\s*=\s*(\w+)", text)
        if m and m.group(1) in {"fail", "softfail", "permerror", "temperror", "none"}:
            out.append(Finding(f"{mech}_{m.group(1)}", fail_pts, f"{mech.upper()} result was '{m.group(1)}'."))
    return out


def check_sender(from_name: str, from_addr: str, reply_to: str, return_path: str) -> list[Finding]:
    out: list[Finding] = []
    from_dom = registered_domain(from_addr.split("@")[-1]) if "@" in from_addr else ""

    if reply_to and "@" in reply_to:
        rt_dom = registered_domain(reply_to.split("@")[-1])
        if from_dom and rt_dom != from_dom:
            out.append(Finding("reply_to_mismatch", 20, f"Reply-To domain ({rt_dom}) differs from From domain ({from_dom})."))

    if return_path and "@" in return_path:
        rp_dom = registered_domain(return_path.split("@")[-1])
        if from_dom and rp_dom != from_dom:
            out.append(Finding("return_path_mismatch", 10, f"Return-Path domain ({rp_dom}) differs from From domain ({from_dom})."))

    # Display-name spoofing: name claims a brand or contains an email-like domain
    name = (from_name or "").lower()
    for brand, official in BRANDS.items():
        if brand in name and from_dom and from_dom not in official:
            out.append(Finding("display_name_spoof", 20, f"Display name mentions '{brand}' but the address is from {from_dom}."))
            break
    m = re.search(r"[\w.-]+@([\w.-]+\.\w+)", name)
    if m and from_dom and registered_domain(m.group(1)) != from_dom:
        out.append(Finding("display_name_email_mismatch", 15, "Display name contains a different email address than the real sender."))
    return out


def check_lookalike(domains: set[str]) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for dom in domains:
        reg = registered_domain(dom)
        label = domain_label(reg)
        # undo common look-alike characters (paypa1 -> paypal, micr0soft -> microsoft)
        norm = label.translate(LEET_MAP)
        tokens = [t for t in re.split(r"[-_]", norm) if t]
        for brand, official in BRANDS.items():
            if reg in official or (brand, reg) in seen:
                continue
            hit = None
            if len(brand) >= 5 and brand in norm:
                hit = f"'{reg}' contains the brand '{brand}' but is not an official domain."
            elif len(brand) >= 6 and any(0 < levenshtein(t, brand) <= 2 and abs(len(t) - len(brand)) <= 2 for t in tokens):
                hit = f"'{reg}' looks very similar to '{brand}' (possible typosquat)."
            if hit:
                seen.add((brand, reg))
                out.append(Finding("lookalike_domain", 25, hit))
    return out


def check_keywords(subject: str, body: str) -> list[Finding]:
    out: list[Finding] = []
    text = f"{subject}\n{body}".lower()
    urgency = [w for w in URGENCY_WORDS if w in text]
    creds = [w for w in CREDENTIAL_WORDS if re.search(rf"\b{re.escape(w)}\b", text)]
    if urgency:
        out.append(Finding("urgency_language", min(5 * len(urgency), 15), "Pressure or urgency wording: " + ", ".join(urgency[:4]) + "."))
    if creds:
        out.append(Finding("credential_request", min(5 * len(creds), 15), "Mentions sensitive info or login actions: " + ", ".join(creds[:4]) + "."))
    if urgency and creds:
        out.append(Finding("urgency_plus_credentials", 10, "Combines urgency with a request involving credentials or payment."))
    return out


def check_links(links: list[tuple[str, str]]) -> list[Finding]:
    """links: list of (visible_text, href)."""
    out: list[Finding] = []
    flagged: set[tuple[str, str]] = set()

    def add(rule: str, pts: int, detail: str, key: str) -> None:
        if (rule, key) not in flagged:
            flagged.add((rule, key))
            out.append(Finding(rule, pts, detail))

    for text, href in links:
        host = host_of(href)
        if not host:
            continue
        reg = registered_domain(host)
        if is_ip(host):
            add("ip_address_url", 20, f"Link points to a raw IP address: {host}", host)
        if reg in SHORTENERS or host in SHORTENERS:
            add("url_shortener", 10, f"Link uses a URL shortener: {host}", host)
        if host.startswith("xn--") or ".xn--" in host:
            add("punycode_domain", 15, f"Link uses punycode (possible look-alike characters): {host}", host)
        if reg.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
            add("suspicious_tld", 8, f"Link uses a TLD often abused in phishing: {reg}", host)
        if "@" in urlparse(href).netloc:
            add("at_sign_in_url", 15, f"URL contains '@', which can hide the real destination: {href[:80]}", host)
        if host.count(".") >= 4:
            add("many_subdomains", 8, f"Link has an unusually deep subdomain chain: {host}", host)
        if href.lower().startswith("http://"):
            add("insecure_http", 5, f"Link does not use HTTPS: {host}", host)
        # Anchor text shows one domain, href goes to another
        shown = re.search(r"(?:https?://)?([\w-]+(?:\.[\w-]+)+)", text or "")
        if shown and "." in shown.group(1):
            shown_reg = registered_domain(shown.group(1))
            if shown_reg != reg:
                add("link_text_mismatch", 25, f"Link text shows '{shown_reg}' but actually goes to '{reg}'.", f"{shown_reg}>{reg}")
    return out


def check_attachments(filenames: list[str]) -> list[Finding]:
    out: list[Finding] = []
    for name in filenames:
        low = name.lower()
        parts = low.split(".")
        ext = "." + parts[-1] if len(parts) > 1 else ""
        if ext in RISKY_EXTENSIONS:
            out.append(Finding("risky_attachment", 25, f"Attachment '{name}' has a risky file type ({ext})."))
        if len(parts) >= 3 and ("." + parts[-2]) in {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt"} and ext in RISKY_EXTENSIONS:
            out.append(Finding("double_extension", 15, f"Attachment '{name}' uses a double extension to disguise its type."))
    return out
