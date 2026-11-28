"""Non-HTML responses get a locked-down CSP that sets form-action.

form-action does not fall back to default-src, so a policy of only
default-src 'none' still allows form submission targets. ZAP rule 10055
("Failure to Define Directive with No Fallback") flagged sitemap.xml and
robots.txt for this.
"""
import pytest
from flask import Flask

from security import apply_hardening


@pytest.fixture
def client(monkeypatch):
    monkeypatch.delenv("RAILWAY_ENVIRONMENT", raising=False)
    app = Flask(__name__)
    app.config["TESTING"] = True

    @app.route("/robots.txt")
    def robots():
        return "User-agent: *\n", 200, {"Content-Type": "text/plain; charset=utf-8"}

    @app.route("/sitemap.xml")
    def sitemap():
        return "<urlset/>", 200, {"Content-Type": "application/xml; charset=utf-8"}

    @app.route("/page")
    def page():
        return "<html></html>", 200, {"Content-Type": "text/html; charset=utf-8"}

    apply_hardening(app)
    return app.test_client()


def _directives(csp):
    return {d.strip().split(" ", 1)[0]: d.strip() for d in csp.split(";") if d.strip()}


@pytest.mark.parametrize("path", ["/robots.txt", "/sitemap.xml"])
def test_non_html_csp_is_locked_down(client, path):
    d = _directives(client.get(path).headers["Content-Security-Policy"])
    assert d["default-src"] == "default-src 'none'"
    assert d["frame-ancestors"] == "frame-ancestors 'none'"
    assert d["base-uri"] == "base-uri 'none'"
    assert d["form-action"] == "form-action 'none'"


def test_html_csp_still_sets_no_fallback_directives(client):
    d = _directives(client.get("/page").headers["Content-Security-Policy"])
    for name in ("frame-ancestors", "base-uri", "form-action"):
        assert name in d, name


# --- HTML CSP: cdnjs limited to the exact files calculator.html loads ------

def test_html_csp_does_not_allow_all_of_cdnjs(client):
    csp = client.get("/page").headers["Content-Security-Policy"]
    script_src = _directives(csp)["script-src"].split()
    from urllib.parse import urlsplit

    for src in script_src:
        if src.startswith("'") or src.endswith(":"):
            continue  # keywords ('self', 'nonce-...') and schemes (data:)
        # CSP host sources may omit the scheme; parse them as URLs either way
        # and compare the hostname exactly, not by substring.
        parts = urlsplit(src if "://" in src else f"https://{src}")
        host = parts.hostname or ""
        assert not (host.startswith("*.") and "cdnjs.cloudflare.com".endswith(host[1:])), (
            f"wildcard source would allow all of cdnjs: {src}")
        if host == "cdnjs.cloudflare.com":
            assert parts.path.endswith(".js"), (
                f"cdnjs source must be an exact file, not a host or directory: {src}")


def test_every_cdnjs_script_in_static_html_is_allowed(client):
    """If calculator.html changes its React URLs, CSP must change with it."""
    import pathlib
    import re
    csp = client.get("/page").headers["Content-Security-Policy"]
    allowed = set(_directives(csp)["script-src"].split())
    used = set()
    for html in pathlib.Path("static").glob("*.html"):
        used |= set(re.findall(r'src="(https://cdnjs\.cloudflare\.com/[^"]+)"', html.read_text()))
    assert used, "expected calculator.html to load React from cdnjs"
    assert used <= allowed, f"not in CSP: {used - allowed}"


@pytest.mark.parametrize("path", ["/page", "/robots.txt"])
def test_coop_set(client, path):
    assert client.get(path).headers["Cross-Origin-Opener-Policy"] == "same-origin"
