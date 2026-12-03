"""ZAP baseline hook: make sure every public page is scanned.

The baseline spider does not reliably reach every page behind Cloudflare
(the 2026-11-28 scan never requested /calculator, /tiers or
/security-policy at the origin). This hook requests each page through
ZAP's proxy as soon as ZAP starts, so the passive scanner always sees
them. Keep in sync with static/sitemap.xml and the public GET API routes.

It also drops alerts we cannot act on before the reports are written:
every alert on a Cloudflare-owned host (challenges.cloudflare.com,
*.cloudflarecaptcha.com, static.cloudflareinsights.com, cdnjs) and every
alert on our own /cdn-cgi/ paths, which Cloudflare injects and controls.

Why here and not in rules.tsv: the GitHub action that writes issue #91
honours IGNORE but not OUTOFSCOPE (the 2026-11-28 12:31 scan listed /cdn-cgi/
alerts ten hours after OUTOFSCOPE rules for them went in), and excluding the
hosts from ZAP's proxy did not stop the browser-based spider recording them
(run 47059901578). zap-baseline.py calls the zap_get_alerts hook after the
passive scan and before writing any report, so deleting the alerts there
removes them from the JSON/HTML/MD reports and the issue.

Loaded with: zap-baseline.py ... --hook=/zap/wrk/.zap/hooks.py
"""
import re

SEED_PATHS = [
    "/",
    "/calculator",
    "/calibration",
    "/about",
    "/tiers",
    "/security-policy",
    "/sitemap.xml",
    "/robots.txt",
    "/.well-known/security.txt",
    "/api/manufacturers",
    "/api/device-classes",
    "/api/turnstile-config",
    "/does-not-exist",  # exercise the 404 handler's headers
]


# Third-party hosts we do not control. Regexes match the full URL.
THIRD_PARTY = [
    r"^https?://challenges\.cloudflare\.com/.*",
    r"^https?://[^/]*\.cloudflarecaptcha\.com/.*",
    r"^https?://static\.cloudflareinsights\.com/.*",
    r"^https?://cdnjs\.cloudflare\.com/.*",
]


def zap_started(zap, target):
    for regex in THIRD_PARTY:
        try:
            zap.core.exclude_from_proxy(regex=regex)
        except Exception as exc:  # best effort; zap_get_alerts cleans up
            print(f"hooks.py: could not exclude {regex}: {exc}")

    base = target.rstrip("/")
    for path in SEED_PATHS:
        try:
            zap.core.access_url(url=base + path, followredirects=True)
        except Exception as exc:  # a failed seed must not abort the scan
            print(f"hooks.py: could not seed {path}: {exc}")


_DROP = [re.compile(rx) for rx in THIRD_PARTY] + [re.compile(r"^https?://[^/]+/cdn-cgi/")]


def _droppable(url):
    return any(rx.match(url or "") for rx in _DROP)


def zap_get_alerts(zap, baseurl, ignore_scan_rules, out_of_scope_dict):
    """Delete alerts on hosts and paths we do not control, before the
    baseline script reads alerts and writes reports. Returns None so the
    script's arguments pass through unchanged."""
    dropped = 0
    start, page = 0, 5000
    ids = []
    while True:
        batch = zap.core.alerts(start=start, count=page)
        if not batch:
            break
        ids += [a["id"] for a in batch if _droppable(a.get("url"))]
        if len(batch) < page:
            break
        start += page
    for alert_id in ids:
        try:
            zap.alert.delete_alert(alert_id)
            dropped += 1
        except Exception as exc:
            print(f"hooks.py: could not delete alert {alert_id}: {exc}")
    print(f"hooks.py: dropped {dropped} alert(s) on third-party hosts and /cdn-cgi/")
    return None
