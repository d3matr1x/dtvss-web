"""Origin guard: only serve requests that came through Cloudflare.

Railway's shared edge routes by Host header, so anyone can send
`Host: dtvss.io` straight to it and skip the Cloudflare WAF, Bot Fight
Mode and the dtvss-ipguard Worker (confirmed 2026-12-03: a probe path the
WAF blocks with 403 reached the app directly via `Server: railway-hikari`).

Fix: a Cloudflare Request Header Transform Rule adds a secret header to
every request for dtvss.io. This guard rejects requests that lack it.

Environment:
  DTVSS_ORIGIN_TOKENS   Comma-separated accepted secrets. Two values allow
                        rotation without downtime: add the new one here,
                        update the Cloudflare rule, then drop the old one.
  DTVSS_ORIGIN_GUARD    off | report | enforce
                        Default: report when tokens are set, off otherwise.
                          report:  log requests without a valid header,
                                   serve them normally (rollout check)
                          enforce: answer them with a bare 404

Exempt: /health, because Railway's health check reaches the app directly
and never carries the header. It returns only a static status.

The header value is never logged.
"""
import hmac
import logging
import os

from flask import Response, request

log = logging.getLogger("dtvss.origin_guard")

HEADER = "X-DTVSS-Origin-Auth"
EXEMPT_PATHS = frozenset({"/health"})
MODES = ("off", "report", "enforce")


def _load_config(environ=None):
    env = os.environ if environ is None else environ
    tokens = tuple(
        t.strip() for t in env.get("DTVSS_ORIGIN_TOKENS", "").split(",") if t.strip()
    )
    mode = env.get("DTVSS_ORIGIN_GUARD", "").strip().lower() or (
        "report" if tokens else "off"
    )
    if mode not in MODES:
        log.error("DTVSS_ORIGIN_GUARD=%r is not one of %s; using 'report'", mode, MODES)
        mode = "report"
    if mode != "off" and not tokens:
        log.error("origin guard mode %r but DTVSS_ORIGIN_TOKENS is empty; guard off", mode)
        mode = "off"
    for t in tokens:
        if len(t) < 32:
            log.warning("an origin token is shorter than 32 characters; use a longer one")
    return tokens, mode


def _valid(value, tokens):
    if not value:
        return False
    supplied = value.encode()
    # Check every token so timing does not reveal which one matched.
    ok = False
    for t in tokens:
        ok |= hmac.compare_digest(supplied, t.encode())
    return ok


def init_origin_guard(app, environ=None):
    """Register the guard. Call right after creating the app so it runs
    before every other before_request hook (rate limiting included)."""
    tokens, mode = _load_config(environ)
    app.config["ORIGIN_GUARD_MODE"] = mode
    log.info("origin guard mode: %s (%d token(s))", mode, len(tokens))
    if mode == "off":
        from security import is_managed_deploy
        if is_managed_deploy():
            log.warning("origin guard is OFF on a managed deploy: Cloudflare can be bypassed")
        return

    @app.before_request
    def _origin_guard():
        if request.path in EXEMPT_PATHS:
            return None
        if _valid(request.headers.get(HEADER), tokens):
            return None
        # request.path is URL-decoded, so %0a arrives as a real newline.
        # _log_safe_value strips control characters and escapes the rest;
        # the explicit CR/LF replace is what CodeQL recognises (alert #85).
        from security import _log_safe_value
        safe_path = _log_safe_value(request.path[:200]).replace("\r", "").replace("\n", "")
        safe_method = _log_safe_value(request.method[:16]).replace("\r", "").replace("\n", "")
        log.warning(
            "origin guard: request without valid %s (%s): %s %s",
            HEADER,
            "present" if request.headers.get(HEADER) else "missing",
            safe_method,
            safe_path,
        )
        if mode == "enforce":
            return Response("Not Found", status=404, mimetype="text/plain")
        return None
