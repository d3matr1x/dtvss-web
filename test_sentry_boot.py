"""Sentry code paths must work with the installed sentry-sdk.

CI never sets SENTRY_DSN, so the app normally skips sentry_sdk.init() and
the Tier 2 failure reporter's Sentry branch. That hid a boot crash in the
sentry-sdk 3.0.1 bump (PR #92): `Unknown option 'profiles_sample_rate'`.

These tests run in a subprocess with a dummy DSN pointing at a closed
local port, so nothing is ever sent anywhere.
"""
import os
import pathlib
import subprocess
import sys
import textwrap

REPO = pathlib.Path(__file__).parent
DUMMY_DSN = "http://public@127.0.0.1:9/1"


def run(code):
    env = {k: v for k, v in os.environ.items() if not k.startswith("SENTRY")}
    env["SENTRY_DSN"] = DUMMY_DSN
    return subprocess.run(
        [sys.executable, "-c", textwrap.dedent(code)],
        cwd=REPO, env=env, capture_output=True, text=True, timeout=120,
    )


def test_app_boots_with_sentry_enabled():
    r = run("""
        import sentry_sdk, app
        assert sentry_sdk.get_client().is_active(), "sentry_sdk.init did not take effect"
        print("BOOT_OK", sentry_sdk.VERSION)
    """)
    assert r.returncode == 0 and "BOOT_OK" in r.stdout, r.stderr[-2000:]


def test_tier2_failure_report_uses_supported_sentry_api():
    r = run("""
        import app as appmod
        from tier2_auth import _report_failure
        with appmod.app.test_request_context("/api/tier2/x"):
            _report_failure("unknown", "x" * 40)
        print("REPORT_OK")
    """)
    assert r.returncode == 0 and "REPORT_OK" in r.stdout, r.stderr[-2000:]
