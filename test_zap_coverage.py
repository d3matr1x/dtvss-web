"""The ZAP hook must tell our app apart from a Cloudflare page.

App responses come from the real Flask app, so this also fails if the CSP
or a seeded route changes without .zap/hooks.py being updated.
"""
import importlib.util
import json
from pathlib import Path

import pytest

ZAP_DIR = Path(__file__).parent / ".zap"
BASE = "https://dtvss.io"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ZAP_DIR / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


hooks, check = _load("hooks"), _load("check_coverage")

CHALLENGE = (
    "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=UTF-8\r\n"
    "cf-mitigated: challenge\r\n"
    "Content-Security-Policy: default-src 'none'; script-src 'nonce-abc'\r\n\r\n"
)
CF_ERROR = "HTTP/1.1 522\r\nContent-Type: text/html\r\nServer: cloudflare\r\n\r\n"


def _msg(path, response, base=BASE):
    return {"requestHeader": f"GET {base}{path} HTTP/1.1\r\nHost: x\r\n\r\n",
            "responseHeader": response}


@pytest.fixture(scope="module")
def good(tmp_path_factory):
    mp = pytest.MonkeyPatch()
    mp.setenv("DTVSS_DATA_DIR", str(tmp_path_factory.mktemp("data")))
    mp.delenv("RAILWAY_ENVIRONMENT", raising=False)
    from app import app
    client = app.test_client()
    out = {}
    for path in hooks.SEED_PATHS:
        r = client.get(path)
        head = "".join(f"{k}: {v}\r\n" for k, v in r.headers)
        out[path] = f"HTTP/1.1 {r.status}\r\n{head}\r\n"
    yield out
    mp.undo()


class FakeCore:
    def __init__(self, messages, sites):
        self._messages, self.sites, self.purged = messages, sites, []

    def messages(self, baseurl=None, start=0, count=500):
        hits = [m for m in self._messages
                if m["requestHeader"].split(" ")[1].startswith(baseurl)]
        return hits[start:start + count]

    def delete_site_node(self, url, method=None, postdata=None):
        self.purged.append(url)


def _run(monkeypatch, tmp_path, messages, sites=(BASE,)):
    out = tmp_path / "cov.json"
    monkeypatch.setattr(hooks, "COVERAGE_FILE", str(out))
    zap = type("Zap", (), {"core": FakeCore(messages, list(sites))})()
    assert hooks.zap_get_alerts(zap, BASE, [], {}) is None
    return json.loads(out.read_text()), check.main([str(out)]), zap


def test_real_app_passes(good, monkeypatch, tmp_path):
    cov, code, _ = _run(monkeypatch, tmp_path, [_msg(p, r) for p, r in good.items()])
    assert cov["missing"] == {} and code == 0


@pytest.mark.parametrize("bad", [CHALLENGE, CF_ERROR])
def test_cloudflare_page_fails(good, monkeypatch, tmp_path, bad):
    msgs = [_msg(p, bad if p == "/about" else r) for p, r in good.items()]
    cov, code, _ = _run(monkeypatch, tmp_path, msgs)
    assert list(cov["missing"]) == ["/about"] and code == 1


def test_ok_status_without_app_csp_fails(good, monkeypatch, tmp_path):
    msgs = [_msg(p, r) for p, r in good.items() if p != "/"]
    msgs.append(_msg("/", "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                          "Content-Security-Policy: default-src 'none'; script-src 'nonce-x'\r\n\r\n"))
    cov, code, _ = _run(monkeypatch, tmp_path, msgs)
    assert list(cov["missing"]) == ["/"] and code == 1


@pytest.mark.parametrize("challenge_first", [True, False])
def test_spider_challenge_only_warns(good, monkeypatch, tmp_path, capsys, challenge_first):
    msgs = [_msg(p, r) for p, r in good.items()]
    msgs.insert(0 if challenge_first else len(msgs), _msg("/", CHALLENGE))
    bench = "https://5bav82-m.ns1pcdn.net"
    cov, code, zap = _run(monkeypatch, tmp_path, msgs, (BASE, bench))
    assert code == 0 and cov["challenged"] == ["/"]
    assert cov["benchmark_hosts"] == [bench] and zap.core.purged == [bench]
    assert "::warning::" in capsys.readouterr().out


def test_unrequested_page_and_other_host_fail(good, monkeypatch, tmp_path):
    msgs = [_msg(p, r) for p, r in good.items() if p != "/about"]
    msgs.append(_msg("/about", good["/about"], BASE + ".example"))
    cov, code, _ = _run(monkeypatch, tmp_path, msgs)
    assert cov["missing"] == {"/about": "never requested"} and code == 1


def test_missing_record_fails(tmp_path):
    path = str(tmp_path / "none.json")
    assert check.main([path]) == 1
    assert check.main(["--warn-only", path]) == 1


def test_warn_only_reports_missing_pages_without_failing(good, monkeypatch, tmp_path, capsys):
    msgs = [_msg(p, CHALLENGE if p == "/about" else r) for p, r in good.items()]
    _run(monkeypatch, tmp_path, msgs)
    capsys.readouterr()
    assert check.main(["--warn-only", str(tmp_path / "cov.json")]) == 0
    out = capsys.readouterr().out
    assert "::warning::ZAP did not scan /about" in out and "::error::" not in out


@pytest.mark.parametrize("host", [
    "benchmarks.cdn.compute-pipe.com", "benchmarks.cdn-b.compute-pipe.com",
    "benchmarks.cdn-c.compute-pipe.com", "1xtvhvx-m.ns1pcdn.net",
    "5bav82-m.ns1pcdn.net", "1xtsor1-m.ns1pcdn.net", "1lmnv6z-m.ns1pcdn.net",
    "ns1p-aws-backed.global.ssl.fastly.net", "performance.radar.cloudflare.com"])
def test_benchmark_hosts_are_filtered(host):
    assert hooks._is_third_party(f"https://{host}/")


def test_our_host_is_never_filtered():
    assert not hooks._is_third_party(BASE + "/")
