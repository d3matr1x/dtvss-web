"""Keep Tier 2 feed tokens out of logs and error reports.

A Tier 2 token is the customer's credential and travels in the URL path
(/rss/feed/<token>.xml, /tier2/ping/<token>). gunicorn's access log and
Sentry both record request paths, so without this the plaintext token was
written to Railway's log store on every feed poll.

Dependency-free on purpose: gunicorn.conf.py imports it in the master
process before the app is loaded.

Not covered: Railway's edge HTTP logs and Cloudflare's logs record the path
before the request reaches us. Rotate a token if those logs are exposed.
"""
from __future__ import annotations

import re

REDACTED = "[redacted]"

# The token segment after /rss/feed/ or /tier2/ping/, up to (not including)
# a ".xml" suffix, the next path/query/fragment delimiter, whitespace, a
# quote, or the end of the string. Any characters count, so malformed or
# probing tokens are redacted too.
_TOKEN_IN_PATH = re.compile(
    r"(/(?:rss/feed|tier2/ping)/)[^/?#\s\"']+?(?=\.xml\b|[/?#\s\"']|$)"
)


def redact_tier2_tokens(text):
    """Return text with any Tier 2 token in a URL path replaced."""
    if not isinstance(text, str) or not text:
        return text
    return _TOKEN_IN_PATH.sub(r"\1" + REDACTED, text)


def scrub_sentry_event(event, hint=None):
    """Sentry before_send / before_send_transaction hook."""
    try:
        req = event.get("request")
        if isinstance(req, dict):
            for k in ("url", "query_string"):
                if k in req:
                    req[k] = redact_tier2_tokens(req[k])
            headers = req.get("headers")
            if isinstance(headers, dict):
                for hk in list(headers):
                    if hk.lower() == "referer":
                        headers[hk] = redact_tier2_tokens(headers[hk])
        if "transaction" in event:
            event["transaction"] = redact_tier2_tokens(event["transaction"])
        crumbs = event.get("breadcrumbs")
        values = crumbs.get("values") if isinstance(crumbs, dict) else crumbs
        for c in values or []:
            if isinstance(c, dict):
                if "message" in c:
                    c["message"] = redact_tier2_tokens(c["message"])
                data = c.get("data")
                if isinstance(data, dict) and "url" in data:
                    data["url"] = redact_tier2_tokens(data["url"])
    except Exception:
        pass  # never drop an error report because scrubbing failed
    return event
