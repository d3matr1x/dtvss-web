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
