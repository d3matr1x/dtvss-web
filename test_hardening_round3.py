"""Regression tests for the 2026-11-28 active security review.

1. Client IP behind Cloudflare (rate limits were per Cloudflare server)
2. Tier 2 tokens kept out of gunicorn access logs and Sentry events
3. Index pipeline must not hold _lock across network I/O
4. Per-IP limit on Tier 2 routes
5. Strict kev parsing on /api/score
"""
from __future__ import annotations

import os
import subprocess
import sys
import textwrap
import threading

import pytest
from flask import Flask, jsonify

from security import apply_hardening, get_real_client_ip, parse_kev_flag
from log_redaction import redact_tier2_tokens, scrub_sentry_event

TOKEN = "Zx9_kq-3vT1mN8pQ2rS5uW7yA0bC4dE6fG8hJ1kL2mN"  # fake, 43 chars


# --- 1. Client IP ---------------------------------------------------------

@pytest.fixture
def ip_client(monkeypatch):
    monkeypatch.delenv("RAILWAY_ENVIRONMENT", raising=False)
    monkeypatch.setenv("DTVSS_PROXY_HOPS", "1")
    app = Flask(__name__)
    app.config["TESTING"] = True

    @app.route("/ip")
    def ip():
        # JSON, not text/html: the value derives from request headers.
        return jsonify(ip=get_real_client_ip())

    apply_hardening(app)
    return app.test_client()


def _ip(client, xff, **headers):
    return client.get("/ip", headers={"X-Forwarded-For": xff, **headers}).get_json()["ip"]


def test_cloudflare_peer_uses_cf_connecting_ip(ip_client):
    # Railway appends the Cloudflare edge address that connected to it.
    assert _ip(ip_client, "198.51.100.7, 104.22.222.88",
               **{"CF-Connecting-IP": "198.51.100.7"}) == "198.51.100.7"


def test_cloudflare_peer_ipv6(ip_client):
    assert _ip(ip_client, "2606:4700::1", **{"CF-Connecting-IP": "2001:db8::5"}) == "2001:db8::5"


def test_direct_client_cannot_forge_with_cf_header(ip_client):
    # Bypasses Cloudflare: Railway appends the attacker's real address.
    assert _ip(ip_client, "9.9.9.9, 203.0.113.50",
               **{"CF-Connecting-IP": "9.9.9.9"}) == "203.0.113.50"


def test_forged_xff_entries_ignored(ip_client):
    assert _ip(ip_client, "1.2.3.4, 5.6.7.8, 104.16.0.1",
               **{"CF-Connecting-IP": "198.51.100.20"}) == "198.51.100.20"


def test_cloudflare_peer_with_bad_header_falls_back_to_peer(ip_client):
    assert _ip(ip_client, "104.22.222.88", **{"CF-Connecting-IP": "not-an-ip"}) == "104.22.222.88"


def test_non_cloudflare_peer_without_header(ip_client):
    assert _ip(ip_client, "100.64.0.3") == "100.64.0.3"  # Railway health check


# --- 2. Tier 2 tokens out of logs and Sentry -----------------------------

@pytest.mark.parametrize("text,expected", [
    (f"GET /rss/feed/{TOKEN}.xml HTTP/1.1", "GET /rss/feed/[redacted].xml HTTP/1.1"),
    (f"/tier2/ping/{TOKEN}", "/tier2/ping/[redacted]"),
    (f"https://dtvss.io/rss/feed/{TOKEN}.xml?x=1", "https://dtvss.io/rss/feed/[redacted].xml?x=1"),
    ("/rss/feed/abc'%3Cscript%3E.xml", "/rss/feed/[redacted]'%3Cscript%3E.xml"),
    ("GET /api/manufacturers HTTP/1.1", "GET /api/manufacturers HTTP/1.1"),
    ("", ""),
])
def test_redact_tier2_tokens(text, expected):
    assert redact_tier2_tokens(text) == expected


def test_gunicorn_access_log_redacts_token():
    import importlib.util
    from gunicorn.config import Config

    spec = importlib.util.spec_from_file_location(
        "gunicorn_conf", os.path.join(os.path.dirname(__file__), "gunicorn.conf.py"))
    conf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(conf)

    class Req:
        method, uri, path, query = "GET", f"/rss/feed/{TOKEN}.xml", f"/rss/feed/{TOKEN}.xml", ""
        version = (1, 1)
        headers = [("REFERER", f"https://dtvss.io/rss/feed/{TOKEN}.xml")]

    class Resp:
        status = "200 OK"
        sent = 10
        headers = []

    import datetime
    environ = {"REMOTE_ADDR": "198.51.100.7", "REQUEST_METHOD": "GET",
               "RAW_URI": Req.uri, "PATH_INFO": Req.path, "QUERY_STRING": "",
               "SERVER_PROTOCOL": "HTTP/1.1"}
    logger = conf.RedactingLogger(Config())
    atoms = logger.atoms(Resp(), Req(), environ, datetime.timedelta(seconds=0.01))
    assert all(TOKEN not in str(v) for v in atoms.values()), atoms
    assert "[redacted]" in atoms["r"]


def test_sentry_event_scrubbed():
    event = {
        "request": {"url": f"https://dtvss.io/rss/feed/{TOKEN}.xml", "query_string": "",
                    "headers": {"Referer": f"https://dtvss.io/tier2/ping/{TOKEN}"}},
        "transaction": f"/rss/feed/{TOKEN}.xml",
        "breadcrumbs": {"values": [{"message": f"GET /rss/feed/{TOKEN}.xml",
                                    "data": {"url": f"/tier2/ping/{TOKEN}"}}]},
    }
    out = scrub_sentry_event(event)
    assert TOKEN not in repr(out)
    assert out["request"]["url"].endswith("/rss/feed/[redacted].xml")


# --- 3. Pipeline must not hold _lock during network I/O ------------------

RSS = b"""<?xml version="1.0"?><rss><channel><item>
<title>Baxter Example Infusion Pump</title>
<link>https://www.cisa.gov/news-events/ics-medical-advisories/icsma-26-001-01</link>
</item></channel></rss>"""
PAGE = b"<html>CVE-2026-11111 and CVE-2026-22222</html>"


def test_pipeline_releases_lock_during_nvd_enrichment(monkeypatch):
    import index_loader as il

    monkeypatch.setattr(il, "_index", {"manufacturers": {}})
    monkeypatch.setattr(il, "NVD_DELAY", 0)
    monkeypatch.setattr(il, "_save_index", lambda: None)
    monkeypatch.setattr(il, "safe_fetch_bytes",
                        lambda url, **kw: RSS if url == il.ICSMA_RSS_URL else PAGE)

    lock_held, reader_ok = [], []

    def fake_enrich(cve_id):
        lock_held.append(il._lock.locked())
        # A request-path reader must be able to run while we "wait on NVD".
        t = threading.Thread(target=lambda: reader_ok.append(il.search_manufacturer_cves("baxter") is not None))
        t.start()
        t.join(timeout=2)
        return {"description": "d", "cvss_version": "3.1", "cvss_vector": "",
                "base_score": 7.5, "severity": "HIGH", "published": "2026-01-01"}

    monkeypatch.setattr(il, "_nvd_enrich_cve", fake_enrich)
    il._run_pipeline_once()

    assert lock_held == [False, False], "pipeline held _lock during NVD enrichment"
    assert reader_ok == [True, True], "a search blocked while the pipeline enriched CVEs"
    mdm = next(iter(il._index["manufacturers"].values()))
    assert mdm["cve_count"] == 2 and mdm["status"] == "has_cves"
    assert len(mdm["advisory_urls"]) == 1

    # Second pass: advisory already known, nothing re-fetched or duplicated.
    lock_held.clear()
    il._run_pipeline_once()
    assert lock_held == []
    assert next(iter(il._index["manufacturers"].values()))["cve_count"] == 2


# --- 4. Per-IP limit on Tier 2 routes ------------------------------------

def test_tier2_per_ip_limit(tmp_path):
    """Run in a subprocess: importing app starts background threads."""
    script = textwrap.dedent("""
        import secrets, app
        c = app.app.test_client()
        codes = [c.get(f"/rss/feed/{secrets.token_urlsafe(32)[:43]}.xml",
                       headers={"X-Forwarded-For": "198.51.100.9"}).status_code
                 for _ in range(35)]
        print(codes.index(429) + 1 if 429 in codes else 0)
    """)
    env = {**os.environ, "CUSTOMERS_PATH": str(tmp_path / "customers.json"),
           "DTVSS_DEV_ALLOW_UNENCRYPTED": "1", "DTVSS_DATA_DIR": str(tmp_path),
           "DTVSS_AUDIT_LOG_PATH": str(tmp_path / "audit.log")}
    env.pop("RAILWAY_ENVIRONMENT", None)
    env.pop("REDIS_URL", None)
    out = subprocess.run([sys.executable, "-c", script], cwd=os.path.dirname(__file__) or ".",
                         env=env, capture_output=True, text=True, timeout=120)
    first_429 = int(out.stdout.strip().splitlines()[-1])
    assert first_429 == 31, f"expected 429 on attempt 31, got {first_429}\n{out.stderr[-2000:]}"


# --- 5. Strict kev ---------------------------------------------------------

@pytest.mark.parametrize("value,expected", [(True, True), (False, False), (1, True), (0, False), (None, False)])
def test_kev_accepts_booleans(value, expected):
    assert parse_kev_flag(value) is expected


@pytest.mark.parametrize("value", ["false", "true", "0", "yes", 2, -1, 1.0, [], {}])
def test_kev_rejects_everything_else(value):
    with pytest.raises(ValueError):
        parse_kev_flag(value)
