"""Work out how many gunicorn workers this process belongs to.

app.py refuses to start with in-memory rate limits when there is more than one
worker, because each worker would keep its own counters and every limit would
be multiplied by the worker count. It used to read only WEB_CONCURRENCY, but
railway.toml sets `--workers 4` on the command line, so the guard saw 1 and
never fired.

Gunicorn's precedence is: command line, then GUNICORN_CMD_ARGS, then the
WEB_CONCURRENCY default. Workers are forked from the master, so sys.argv in a
worker is still the gunicorn command line. A gunicorn.conf.py is not read here;
this repo doesn't use one.
"""
from __future__ import annotations

import os
import shlex
from collections.abc import Mapping, Sequence


def _workers_from_args(args: Sequence[str]) -> int | None:
    found = None
    it = iter(range(len(args)))
    for i in it:
        a = args[i]
        value = None
        if a in ("-w", "--workers"):
            if i + 1 < len(args):
                value = args[i + 1]
                next(it, None)
        elif a.startswith("--workers="):
            value = a.split("=", 1)[1]
        elif a.startswith("-w") and len(a) > 2:
            value = a[2:]
        if value is not None:
            try:
                found = int(value)  # last occurrence wins, as in argparse
            except ValueError:
                # Ignore an invalid --workers value and keep scanning for a
                # valid later one; the caller falls back to env/defaults.
                continue
    return found


def gunicorn_worker_count(argv: Sequence[str] | None = None,
                          env: Mapping[str, str] | None = None) -> int:
    """Best-effort worker count. Returns 1 when not running under gunicorn
    and nothing says otherwise."""
    import sys

    argv = list(sys.argv if argv is None else argv)
    env = os.environ if env is None else env

    if argv and "gunicorn" in os.path.basename(argv[0]):
        n = _workers_from_args(argv[1:])
        if n is not None:
            return max(n, 1)

    cmd_args = env.get("GUNICORN_CMD_ARGS", "")
    if cmd_args:
        n = _workers_from_args(shlex.split(cmd_args))
        if n is not None:
            return max(n, 1)

    try:
        return max(int(env.get("WEB_CONCURRENCY", "1") or "1"), 1)
    except ValueError:
        return 1
