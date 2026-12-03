"""Origin guard: requests that skip Cloudflare must not reach the app."""
import logging
import pathlib

import pytest
from flask import Flask

from origin_guard import HEADER, init_origin_guard

TOKEN = "t" * 40
OLD = "o" * 40


def make_app(**env):
    app = Flask(__name__)
    init_origin_guard(app, environ=env)
    ran = []

    @app.before_request
    def later_hook():          # stands in for rate limiting etc.
        ran.append(True)

    @app.route("/")
    def index():
        return "app"

    @app.route("/health")
    def health():
        return "ok"

    return app, ran


def get(app, path="/", token=None):
    headers = {HEADER: token} if token is not None else {}
    return app.test_client().get(path, headers=headers)


def test_off_without_tokens():
    app, _ = make_app()
    assert app.config["ORIGIN_GUARD_MODE"] == "off"
    assert get(app).status_code == 200


def test_defaults_to_report_when_tokens_set():
    app, _ = make_app(DTVSS_ORIGIN_TOKENS=TOKEN)
    assert app.config["ORIGIN_GUARD_MODE"] == "report"


def test_report_mode_serves_but_logs(caplog):
    app, _ = make_app(DTVSS_ORIGIN_TOKENS=TOKEN, DTVSS_ORIGIN_GUARD="report")
    with caplog.at_level(logging.WARNING, logger="dtvss.origin_guard"):
        r = get(app)
    assert r.status_code == 200
    assert "missing" in caplog.text


@pytest.mark.parametrize("token", [None, "", "wrong", TOKEN[:-1], TOKEN + "x"])
def test_enforce_rejects_bad_or_missing(token):
    app, ran = make_app(DTVSS_ORIGIN_TOKENS=TOKEN, DTVSS_ORIGIN_GUARD="enforce")
    r = get(app, token=token)
    assert r.status_code == 404
    assert r.get_data(as_text=True) == "Not Found"
    assert not ran, "later hooks must not run for rejected requests"


def test_enforce_accepts_valid():
    app, ran = make_app(DTVSS_ORIGIN_TOKENS=TOKEN, DTVSS_ORIGIN_GUARD="enforce")
    assert get(app, token=TOKEN).status_code == 200
    assert ran


def test_rotation_accepts_either_token():
    app, _ = make_app(DTVSS_ORIGIN_TOKENS=f"{OLD}, {TOKEN}", DTVSS_ORIGIN_GUARD="enforce")
    assert get(app, token=OLD).status_code == 200
    assert get(app, token=TOKEN).status_code == 200


def test_health_exempt():
    app, _ = make_app(DTVSS_ORIGIN_TOKENS=TOKEN, DTVSS_ORIGIN_GUARD="enforce")
    assert get(app, "/health").status_code == 200


def test_health_exemption_is_exact():
    app, _ = make_app(DTVSS_ORIGIN_TOKENS=TOKEN, DTVSS_ORIGIN_GUARD="enforce")
    assert get(app, "/health/../").status_code == 404
    assert get(app, "/healthz").status_code == 404


def test_enforce_without_tokens_falls_back_to_off():
    app, _ = make_app(DTVSS_ORIGIN_GUARD="enforce")
    assert app.config["ORIGIN_GUARD_MODE"] == "off"


def test_bad_mode_falls_back_to_report():
    app, _ = make_app(DTVSS_ORIGIN_TOKENS=TOKEN, DTVSS_ORIGIN_GUARD="block")
    assert app.config["ORIGIN_GUARD_MODE"] == "report"


def test_token_never_logged(caplog):
    app, _ = make_app(DTVSS_ORIGIN_TOKENS=TOKEN, DTVSS_ORIGIN_GUARD="enforce")
    with caplog.at_level(logging.DEBUG):
        get(app, token="attacker-guess-value")
        get(app, token=TOKEN)
    assert TOKEN not in caplog.text
    assert "attacker-guess-value" not in caplog.text


def test_registered_before_other_hooks_in_app_py():
    src = (pathlib.Path(__file__).parent / "app.py").read_text()
    guard = src.index("init_origin_guard(app)")
    assert guard < src.index("Limiter(")
    assert guard < src.index("@app.before_request") if "@app.before_request" in src else True
    assert guard < src.index("@app.after_request")


def test_log_injection_neutralised(caplog):
    app, _ = make_app(DTVSS_ORIGIN_TOKENS=TOKEN, DTVSS_ORIGIN_GUARD="report")
    with caplog.at_level(logging.WARNING, logger="dtvss.origin_guard"):
        get(app, "/x%0d%0a2026-12-03 [INFO] forged entry%1b[31m")
    msgs = [r.getMessage() for r in caplog.records if r.name == "dtvss.origin_guard"]
    assert len(msgs) == 1
    assert "\n" not in msgs[0] and "\r" not in msgs[0] and "\x1b" not in msgs[0]
