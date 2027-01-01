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

It also records whether ZAP saw our app or a Cloudflare page. Cloudflare
may answer with a challenge or error page, and a scan of that page says
nothing about us. Before purging, the hook checks the recorded responses
and writes zap-coverage.json, which .zap/check_coverage.py turns into a
pass or fail. This cannot be done by raising here: the action swallows
exit codes 1 and 2 when fail_action is false.

Loaded with: zap-baseline.py ... --hook=/zap/wrk/.zap/hooks.py
"""
import json
import os
import re
from urllib.parse import urlsplit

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

# Statuses a seeded page may return. Anything not listed must return 200.
SEED_STATUS = {
    "/tiers": {200, 404},  # parked: app.py aborts with 404 until re-enabled
    "/does-not-exist": {404},
}

# Cloudflare serves or may rewrite these, so our CSP is not expected.
# security.txt was verified 2026-11-28 (see rules.tsv).
NO_CSP_CHECK = {"/robots.txt", "/.well-known/security.txt"}

COVERAGE_FILE = os.environ.get("ZAP_COVERAGE_FILE", "/zap/wrk/zap-coverage.json")


# Third-party hosts we do not control. Regexes match the full URL.
THIRD_PARTY = [
    r"^https?://challenges\.cloudflare\.com/.*",
    r"^https?://[^/]*\.cloudflarecaptcha\.com/.*",
    r"^https?://static\.cloudflareinsights\.com/.*",
    r"^https?://cdnjs\.cloudflare\.com/.*",
]

# CDN speed-test hosts that Cloudflare's own error and challenge pages load
# in the browser. Our CSP blocks them, so seeing one means the AJAX spider
# was shown a Cloudflare page. Recorded in zap-coverage.json, then purged.
CF_BENCHMARK = [
    r"^https?://([^/]+\.)?radar\.cloudflare\.com/.*",
    r"^https?://benchmarks\.cdn(-[a-z])?\.compute-pipe\.com/.*",
    r"^https?://[^/]+\.ns1pcdn\.net/.*",
    r"^https?://ns1p-aws-backed\.global\.ssl\.fastly\.net/.*",
]


def zap_started(zap, target):
    base = target.rstrip("/")
    for path in SEED_PATHS:
        try:
            zap.core.access_url(url=base + path, followredirects=True)
        except Exception as exc:  # a failed seed must not abort the scan
            print(f"hooks.py: could not seed {path}: {exc}")


_THIRD_PARTY_RX = [re.compile(rx) for rx in THIRD_PARTY + CF_BENCHMARK]
_CF_BENCHMARK_RX = [re.compile(rx) for rx in CF_BENCHMARK]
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


def _parse_response(raw):
    """Return (status, headers) with lower-case names, or (0, {})."""
    lines = (raw or "").splitlines()
    parts = lines[0].split() if lines else []
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    headers = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            key, value = name.strip().lower(), value.strip()
            headers[key] = f"{headers[key]}, {value}" if key in headers else value
    return status, headers


def _is_challenge(headers):
    return headers.get("cf-mitigated", "").lower() == "challenge"


def _has_app_csp(headers):
    """True if the CSP is the one security.py sets. A nonce alone proves
    nothing, because Cloudflare's challenge pages may use nonces too."""
    policy = {}
    for directive in headers.get("content-security-policy", "").split(";"):
        name, _, value = directive.strip().partition(" ")
        policy.setdefault(name.lower(), value.strip())
    is_html = headers.get("content-type", "").lower().startswith("text/html")
    source = "'self'" if is_html else "'none'"
    return (
        policy.get("default-src") == source
        and policy.get("base-uri") == source
        and policy.get("form-action") == source
        and policy.get("frame-ancestors") == "'none'"
        and (not is_html or "'nonce-" in policy.get("script-src", ""))
    )


def _seed_problem(path, status, headers):
    """Return why this response is not our page, or None if it is."""
    if _is_challenge(headers):
        return f"Cloudflare challenge (HTTP {status})"
    if status not in SEED_STATUS.get(path, {200}):
        return f"unexpected HTTP {status}"
    if path not in NO_CSP_CHECK and not _has_app_csp(headers):
        return f"HTTP {status} without the app's CSP"
    return None


def _coverage(zap, baseurl, sites):
    """Compare what ZAP recorded with what our app should return."""
    target = urlsplit(baseurl)
    problems = {path: "never requested" for path in SEED_PATHS}
    challenged, server_errors = set(), set()

    for m in _messages(zap, f"{target.scheme}://{target.netloc}"):
        first = (m.get("requestHeader") or "").split("\r\n", 1)[0].split(" ")
        if len(first) < 2:
            continue
        url = urlsplit(first[1])
        if url.netloc != target.netloc or url.path.startswith(_CDN_CGI):
            continue
        status, headers = _parse_response(m.get("responseHeader"))
        path = url.path or "/"
        if _is_challenge(headers):
            challenged.add(path)
        elif status >= 500:
            server_errors.add(path)
        # One good response is enough: the passive scanner has seen the page.
        if first[0] == "GET" and problems.get(path) is not None:
            problems[path] = _seed_problem(path, status, headers)

    missing = {p: why for p, why in problems.items() if why and p in SEED_PATHS}
    return {
        "ok": not missing,
        "seeded": len(SEED_PATHS),
        "missing": missing,
        "challenged": sorted(challenged),
        "server_errors": sorted(server_errors),
        "benchmark_hosts": sorted(
            s for s in sites
            if any(rx.match(s.rstrip("/") + "/") for rx in _CF_BENCHMARK_RX)
        ),
    }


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
    sites = list(zap.core.sites)

    # Before purging, which removes the evidence. If this fails, no file is
    # written and check_coverage.py fails the job.
    try:
        coverage = _coverage(zap, baseurl, sites)
        with open(COVERAGE_FILE, "w") as f:
            json.dump(coverage, f, indent=2)
        print(f"hooks.py: coverage {json.dumps(coverage)}")
    except Exception as exc:
        print(f"hooks.py: could not record coverage: {exc!r}")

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

    print(f"hooks.py: purged {len(purged_sites)} third-party site(s) "
          f"{purged_sites}, {purged_reqs} /cdn-cgi/ request(s)")
    return None
