"""Served static files must not carry parked-feature markup or dev notes in
comments (ZAP 10027 Information Disclosure - Suspicious Comments).

tiers.html is excluded: /tiers returns 404 and the file is not served.
"""
import pathlib
import re

import pytest

STATIC = pathlib.Path(__file__).parent / "static"
SERVED = sorted(
    p for p in STATIC.glob("*")
    if p.suffix in {".html", ".xml"} and p.name != "tiers.html"
)

HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
JS_LINE_COMMENT = re.compile(r"(?<![:\"'])//([^\n]*)")
JS_BLOCK_COMMENT = re.compile(r"/\*(.*?)\*/", re.S)

FORBIDDEN = re.compile(
    r"/tiers|TIERS?[ A-Z]*DISABLED|RE-ENABLE|white-glove|self-operated",
    re.I,
)


@pytest.mark.parametrize("path", SERVED, ids=lambda p: p.name)
def test_no_parked_feature_comments(path):
    text = path.read_text(encoding="utf-8")
    hits = []
    for rx in (HTML_COMMENT, JS_LINE_COMMENT, JS_BLOCK_COMMENT):
        for m in rx.finditer(text):
            if FORBIDDEN.search(m.group(1)):
                line = text.count("\n", 0, m.start()) + 1
                hits.append(f"line {line}: {m.group(0)[:80]!r}")
    assert not hits, f"{path.name} leaks parked-feature detail in comments:\n" + "\n".join(hits)


def test_no_tiers_links_served():
    for path in SERVED:
        assert 'href="/tiers' not in path.read_text(encoding="utf-8"), path.name
