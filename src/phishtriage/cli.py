"""Command-line interface: python -m phishtriage <file.eml> [--json]"""

from __future__ import annotations

import argparse
import json
import sys

from .analyzer import analyze_file

EXIT_CODES = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="phishtriage", description="Rule-based phishing email triage.")
    p.add_argument("files", nargs="+", help="One or more .eml files to analyse")
    p.add_argument("--json", action="store_true", help="Output JSON instead of text")
    args = p.parse_args(argv)

    worst = 0
    results = []
    for path in args.files:
        try:
            report = analyze_file(path)
        except FileNotFoundError:
            print(f"error: file not found: {path}", file=sys.stderr)
            return 3
        worst = max(worst, EXIT_CODES[report.verdict])
        if args.json:
            results.append({"file": path, **report.to_dict()})
        else:
            print(f"=== {path} ===")
            print(report.to_text())
            print()
    if args.json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
    return worst


if __name__ == "__main__":
    sys.exit(main())
