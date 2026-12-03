"""ZAP baseline hook: make sure every public page is scanned.

The baseline spider does not reliably reach every page behind Cloudflare
(the 2026-11-28 scan never requested /calculator, /tiers or
/security-policy at the origin). This hook requests each page through
ZAP's proxy as soon as ZAP starts, so the passive scanner always sees
them. Keep in sync with static/sitemap.xml and the public GET API routes.

It also keeps third-party hosts out of the scan. The AJAX spider's browser
loads Turnstile and the Web Analytics beacon through ZAP's proxy, so every
Cloudflare-owned host (challenges.cloudflare.com, *.cloudflarecaptcha.com,
static.cloudflareinsights.com) landed in the site tree and produced nightly
alerts we cannot act on (issue #91). Excluding them from the proxy means the
browser fetches them directly: pages still work, ZAP never records them.

Loaded with: zap-baseline.py ... --hook=/zap/wrk/.zap/hooks.py
"""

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
EXCLUDE_FROM_PROXY = [
    r"^https?://challenges\.cloudflare\.com/.*",
    r"^https?://[^/]*\.cloudflarecaptcha\.com/.*",
    r"^https?://static\.cloudflareinsights\.com/.*",
    r"^https?://cdnjs\.cloudflare\.com/.*",
]


def zap_started(zap, target):
    for regex in EXCLUDE_FROM_PROXY:
        try:
            zap.core.exclude_from_proxy(regex=regex)
        except Exception as exc:  # scan third-party noise rather than abort
            print(f"hooks.py: could not exclude {regex}: {exc}")

    base = target.rstrip("/")
    for path in SEED_PATHS:
        try:
            zap.core.access_url(url=base + path, followredirects=True)
        except Exception as exc:  # a failed seed must not abort the scan
            print(f"hooks.py: could not seed {path}: {exc}")
