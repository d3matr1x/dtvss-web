"""Gunicorn settings, loaded automatically from the working directory.

Only the access logger is set here; every other option stays on the start
command in railway.toml, which takes precedence over this file.

RedactingLogger removes Tier 2 feed tokens from access log lines. See
log_redaction.py for why.
"""
import os
import sys

from gunicorn.glogging import Logger

# gunicorn imports this file before it puts the app directory on sys.path.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from log_redaction import redact_tier2_tokens  # noqa: E402


class RedactingLogger(Logger):
    """Redact Tier 2 tokens from every access-log atom.

    The path appears in several atoms (request line, URL, Referer, and the
    {raw_uri}e / {path_info}e environ atoms), and a custom access-log
    format could use any of them, so all string atoms are scrubbed. The
    pattern only matches /rss/feed/<token> and /tier2/ping/<token>, so
    nothing else changes.
    """

    def atoms(self, resp, req, environ, request_time):
        atoms = super().atoms(resp, req, environ, request_time)
        for key, value in list(atoms.items()):
            if isinstance(value, str):
                atoms[key] = redact_tier2_tokens(value)
        return atoms


logger_class = RedactingLogger
