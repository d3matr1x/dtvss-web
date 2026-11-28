"""ZAP baseline hook: make sure every public page is scanned.

The baseline spider does not reliably reach every page behind Cloudflare
(the 2026-11-28 scan never requested /calculator, /tiers or
/security-policy at the origin). This hook requests each page through
ZAP's proxy as soon as ZAP starts, so the passive scanner always sees
them. Keep in sync with static/sitemap.xml and the public GET API routes.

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


def zap_started(zap, target):
    base = target.rstrip("/")
    for path in SEED_PATHS:
        try:
            zap.core.access_url(url=base + path, followredirects=True)
        except Exception as exc:  # a failed seed must not abort the scan
            print(f"hooks.py: could not seed {path}: {exc}")
