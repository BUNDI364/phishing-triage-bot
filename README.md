# 🛡️ Phishing Triage Bot

![CI](https://github.com/BUNDI364/phishing-triage-bot/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

A rule-based tool that analyses suspicious emails (`.eml` files) and gives a **risk score, a verdict, and a plain-English list of reasons**. Built for defenders and learners who want to triage reported phishing quickly and understand *why* an email looks dangerous.

> **Defensive use only.** The tool performs static analysis: it never opens links or attachments. See [SECURITY.md](SECURITY.md).

## ✨ Features

| Check | What it looks for |
|---|---|
| **Authentication** | SPF, DKIM and DMARC failures in `Authentication-Results` |
| **Sender spoofing** | Reply-To / Return-Path mismatches, display-name impersonation of known brands |
| **Look-alike domains** | Typosquats and brand-in-domain tricks (`paypa1-secure-login.xyz`) |
| **Links** | Raw IP URLs, URL shorteners, punycode, `@` tricks, deep subdomains, HTTP, and *link text that shows one site but goes to another* |
| **Language** | Urgency and pressure wording, credential/payment requests |
| **Attachments** | Risky file types and double extensions (`invoice.pdf.exe`) |

Every finding adds points. The total (capped at 100) maps to **LOW / MEDIUM / HIGH**.

## 🚀 Quick start

```bash
git clone https://github.com/BUNDI364/phishing-triage-bot.git
cd phishing-triage-bot
pip install -r requirements.txt     # only needed for running tests

# run without installing
PYTHONPATH=src python -m phishtriage samples/phish_paypal.eml

# or install the command
pip install -e .
phishtriage samples/*.eml
phishtriage samples/phish_paypal.eml --json
```

Exit codes: `0` low risk · `1` medium · `2` high · `3` file not found. This makes it easy to use in scripts.

## 📄 Example output

```text
Subject : URGENT: Your account will be closed - verify your account immediately
From    : PayPal Security <service@paypa1-secure-login.xyz>
Score   : 100/100  🔴 HIGH RISK

Findings:
  [+25] link_text_mismatch: Link text shows 'paypal.com' but actually goes to '192.0.2.45'.
  [+25] lookalike_domain: 'paypa1-secure-login.xyz' contains the brand 'paypal' but is not an official domain.
  [+20] dmarc_fail: DMARC result was 'fail'.
  [+20] reply_to_mismatch: Reply-To domain (mailbox-harvest.top) differs from From domain (...).
  ...
```

Full output: [docs/example_output.txt](docs/example_output.txt)

## 🧠 How it works

```
 .eml file ──► parser (headers, body, links, attachments)
                    │
                    ▼
        rules.py ── authentication · sender · look-alike
                    keywords · links · attachments
                    │
                    ▼
            score (0-100) ──► verdict ──► text / JSON report
```

- `src/phishtriage/analyzer.py`: parses the email and runs the rules
- `src/phishtriage/rules.py`: each rule is a small, readable function
- `src/phishtriage/cli.py`: command-line interface

## 🧪 Tests

```bash
pip install -r requirements.txt
python -m pytest -q
```

## ⚠️ Limitations

- Heuristics produce **false positives and false negatives**. Use the result to prioritise human review, not to make final decisions.
- Brand list is small and easy to extend (`BRANDS` in `rules.py`).
- Does not check live reputation databases, sandbox attachments, or follow redirects (by design).

## 🗺️ Roadmap

- [x] Rule-based analysis with scoring
- [x] CLI with JSON output and exit codes
- [x] Unit tests and CI
- [ ] Optional LLM-written explanation of the verdict (v0.2)
- [ ] Reputation lookups (opt-in, API keys via `.env`)
- [ ] HTML report output
- [ ] Batch analysis of a mailbox export (`.mbox`)

## 📚 What I learned

- How SPF, DKIM and DMARC appear in raw email headers
- Why link text and the real `href` can differ, and how attackers exploit it
- Balancing detection coverage against false positives in rule-based systems

## 📜 License

MIT, see [LICENSE](LICENSE).
