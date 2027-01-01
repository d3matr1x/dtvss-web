"""Fail the ZAP job if the scan did not see our app.

Reads zap-coverage.json, written by .zap/hooks.py. A missing seeded page
fails the job. Cloudflare pages seen elsewhere only warn: the AJAX spider
was challenged, but every seeded page was still scanned.

Usage: python3 .zap/check_coverage.py [zap-coverage.json]
"""
import json
import sys


def _escape(text):
    """Escape a GitHub Actions workflow command message."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def main(path="zap-coverage.json"):
    try:
        with open(path) as f:
            cov = json.load(f)
        ok, missing = cov["ok"], cov["missing"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(_escape(f"::error::No usable ZAP coverage record, so the result is unknown: {exc!r}"))
        return 1

    for page, why in missing.items():
        print("::error::" + _escape(f"ZAP did not scan {page}: {why}"))
    for key, label in (
        ("challenged", "Cloudflare challenged these paths at least once"),
        ("server_errors", "These paths returned HTTP 5xx at least once"),
        ("benchmark_hosts", "A Cloudflare error or challenge page loaded in the browser; speed-test hosts seen"),
    ):
        if cov.get(key):
            print("::warning::" + _escape(f"{label}: {', '.join(cov[key])}"))

    print(f"Seeded pages scanned: {cov['seeded'] - len(missing)} of {cov['seeded']}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:2]))
