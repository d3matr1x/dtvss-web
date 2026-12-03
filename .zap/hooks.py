"""ZAP baseline hook: make sure every public page is scanned.

The baseline spider does not reliably reach every page behind Cloudflare
(the 2026-11-28 scan never requested /calculator, /tiers or
/security-policy at the origin). This hook requests each page through
ZAP's proxy as soon as ZAP starts, so the passive scanner always sees
them. Keep in sync with static/sitemap.xml and the public GET API routes.

It also drops alerts we cannot act on before the reports are written:
everything on Cloudflare-owned hosts (challenges.cloudflare.com,
*.cloudflarecaptcha.com, static.cloudflareinsights.com, cdnjs) and on our
own /cdn-cgi/ paths, which Cloudflare injects and controls.

How, and why this way (traced through ZAP's source, 2026-12-04):
  - Reports are built from ExtensionAlert's in-memory alert tree.
  - The API's alert/deleteAlert only removes the DB row when ZAP runs
    headless (deleteAlertFromDisplay returns early without a view), so
    the alert stays in the report. Run 47060659117 showed this.
  - core/deleteSiteNode -> ExtensionHistory.purge ->
    deleteHistoryReferenceAlerts removes alerts from that tree
    unconditionally, plus the nodes and history.
  - rules.tsv OUTOFSCOPE does not help: the action that writes issue #91
    ignores it.
zap-baseline.py calls the zap_get_alerts hook after the passive scan and
before writing any report, so purging there cleans the JSON/HTML/MD
reports and the issue.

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
    base = target.rstrip("/")
    for path in SEED_PATHS:
        try:
            zap.core.access_url(url=base + path, followredirects=True)
        except Exception as exc:  # a failed seed must not abort the scan
            print(f"hooks.py: could not seed {path}: {exc}")


_THIRD_PARTY_RX = [re.compile(rx) for rx in THIRD_PARTY]
_CDN_CGI = "/cdn-cgi/"


def _is_third_party(url):
    return any(rx.match(url) for rx in _THIRD_PARTY_RX)


def _messages(zap, baseurl, page=500):
    start = 0
    while True:
        batch = zap.core.messages(baseurl=baseurl, start=start, count=page)
        if not batch:
            return
        yield from batch
        if len(batch) < page:
            return
        start += page


def _purge(zap, url, method=None, postdata=None):
    try:
        zap.core.delete_site_node(url=url, method=method, postdata=postdata)
        return True
    except Exception:
        return False  # already purged with a parent, or not in the tree


def zap_get_alerts(zap, baseurl, ignore_scan_rules, out_of_scope_dict):
    """Purge third-party sites and /cdn-cgi/ requests from the Sites tree
    before alerts are read and reports written. Returns None so the
    baseline script's arguments pass through unchanged."""
    before = len(zap.core.alerts())
    sites = list(zap.core.sites)

    purged_sites = [s for s in sites if _is_third_party(s.rstrip("/") + "/") and _purge(zap, s)]

    purged_reqs = 0
    for site in sites:
        if site in purged_sites:
            continue
        for m in _messages(zap, site.rstrip("/") + _CDN_CGI):
            first = (m.get("requestHeader") or "").split("\r\n", 1)[0].split(" ")
            if len(first) < 2:
                continue
            method, url = first[0], first[1]
            if _CDN_CGI in url and _purge(zap, url, method, m.get("requestBody") or None):
                purged_reqs += 1

    after = len(zap.core.alerts())
    print(f"hooks.py: purged {len(purged_sites)} third-party site(s) "
          f"{purged_sites}, {purged_reqs} /cdn-cgi/ request(s); "
          f"alerts {before} -> {after}")
    return None
