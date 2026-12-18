import json

import pytest

from upstream import engine
from upstream.engine import Config, run
from upstream.extractors import ExtractionError, extract
from upstream.models import Source

RSS = """<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>
{items}</channel></rss>"""
RSS_ITEM = "<item><title>{t}</title><link>https://ex.com/{t}</link><guid>{t}</guid></item>"


def rss(*titles):
    return RSS.format(items="".join(RSS_ITEM.format(t=t) for t in titles)).encode()


class FakeResp:
    def __init__(self, body=b"", status=200, headers=None, url="https://ex.com/feed"):
        self.content, self.status_code, self.headers, self.url = body, status, headers or {}, url

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests
            raise requests.HTTPError(f"{self.status_code}")


class FakeSession:
    """Returns queued responses per URL; records request headers."""

    def __init__(self):
        self.queue, self.seen_headers = {}, []

    def get(self, url, headers=None, timeout=None):
        self.seen_headers.append(headers or {})
        resp = self.queue[url].pop(0)
        if isinstance(resp, Exception):
            raise resp
        return resp


@pytest.fixture
def setup(tmp_path, monkeypatch):
    sess = FakeSession()
    monkeypatch.setattr(engine, "make_session", lambda: sess)
    src = Source(id="s1", name="Src", vendor="V", type="feed", url="https://ex.com/feed")
    cfg = Config(sources=[src], channels=[], db_path=str(tmp_path / "st.db"), failure_threshold=2)
    return cfg, sess


def test_first_run_baselines_silently_then_alerts_only_new(setup):
    cfg, sess = setup
    sess.queue["https://ex.com/feed"] = [FakeResp(rss("a", "b")), FakeResp(rss("a", "b", "c"))]
    r1 = run(cfg)
    assert r1.baselined == ["s1"] and r1.findings == []
    r2 = run(cfg)
    assert [f.item.id for f in r2.findings] == ["c"]


def test_failure_threshold_and_recovery(setup):
    import requests
    cfg, sess = setup
    sess.queue["https://ex.com/feed"] = [
        FakeResp(rss("a")),
        requests.ConnectionError("down"),
        requests.ConnectionError("down"),
        requests.ConnectionError("down"),
        FakeResp(rss("a")),
    ]
    run(cfg)
    assert run(cfg).health == []                     # 1 failure: below threshold
    assert [h.kind for h in run(cfg).health] == ["failing"]  # 2nd: alert
    assert run(cfg).health == []                     # 3rd: no repeat alert
    assert [h.kind for h in run(cfg).health] == ["recovered"]


def test_empty_extraction_counts_as_failure(setup):
    cfg, sess = setup
    sess.queue["https://ex.com/feed"] = [FakeResp(rss("a")), FakeResp(rss())]
    run(cfg)
    rep = run(cfg)
    assert "s1" in rep.errors and "min_items" in rep.errors["s1"]


def test_conditional_get_and_304(setup):
    cfg, sess = setup
    sess.queue["https://ex.com/feed"] = [
        FakeResp(rss("a"), headers={"ETag": '"v1"'}),
        FakeResp(status=304),
    ]
    run(cfg)
    rep = run(cfg)
    assert sess.seen_headers[-1].get("If-None-Match") == '"v1"'
    assert rep.errors == {} and rep.findings == []


def test_include_exclude_filters(setup):
    cfg, sess = setup
    cfg.sources[0].include = ["stable"]
    cfg.sources[0].exclude = ["android"]
    sess.queue["https://ex.com/feed"] = [
        FakeResp(rss("x")),
        FakeResp(rss("x", "Stable desktop", "Stable Android", "Beta")),
    ]
    run(cfg)
    assert [f.item.title for f in run(cfg).findings] == ["Stable desktop"]


def test_json_extractor_list_and_dict():
    src = Source(id="j", name="J", vendor="V", type="json", url="u",
                 options={"items_path": "data.vulns", "id_template": "{cve}",
                          "title_template": "{cve} {name}", "link_template": "https://x/{cve}"})
    body = json.dumps({"data": {"vulns": [{"cve": "CVE-1", "name": "n"}]}}).encode()
    [it] = extract(src, body, "u")
    assert (it.id, it.title, it.link) == ("CVE-1", "CVE-1 n", "https://x/CVE-1")

    src2 = Source(id="d", name="D", vendor="V", type="json", url="u", options={"id_template": "{_key}"})
    assert [i.id for i in extract(src2, b'{"8.6.1": {}, "8.5.9": {}}', "u")] == ["8.6.1", "8.5.9"]


def test_html_regex_links_and_selector():
    html = b"""<html><body><div id=main>CVE-2026-0001 and CVE-2026-0001 again, CVE-2026-12345
    <a href="/adv/1">Adv one</a><a href="/other">x</a></div><script>CVE-2099-9999</script>
    <p>CVE-2026-7777 outside</p></body></html>"""
    rx = Source(id="h", name="H", vendor="V", type="html", url="u", options={"select": "#main"})
    assert [i.id for i in extract(rx, html, "https://ex.com/p")] == ["CVE-2026-0001", "CVE-2026-12345"]

    ln = Source(id="l", name="L", vendor="V", type="html", url="u",
                options={"mode": "links", "href_pattern": r"/adv/\d+$"})
    [it] = extract(ln, html, "https://ex.com/p")
    assert (it.id, it.title) == ("https://ex.com/adv/1", "L: Adv one")

    bad = Source(id="b", name="B", vendor="V", type="html", url="u", options={"select": "#nope"})
    with pytest.raises(ExtractionError):
        extract(bad, html, "u")


# --------------------------------------------------------------------------- delivery
from upstream import notify
from upstream.models import Finding, HealthEvent, Item
from upstream.notify import Digest, send, slack_payload, teams_payload


def test_failed_delivery_is_retried_next_run_even_with_etag(setup, monkeypatch):
    cfg, sess = setup
    cfg.channels = [{"name": "chat", "type": "webhook", "url": "https://hook"}]
    calls = []

    def fake_post(url, json=None, timeout=None):
        calls.append(json)
        return FakeResp(status=500 if len(calls) == 1 else 200)

    monkeypatch.setattr(notify.requests, "post", fake_post)
    sess.queue["https://ex.com/feed"] = [
        FakeResp(rss("a"), headers={"ETag": '"v1"'}),
        FakeResp(rss("a", "b"), headers={"ETag": '"v2"'}),
        FakeResp(rss("a", "b"), headers={"ETag": '"v2"'}),  # must be re-fetched, not 304'd
        FakeResp(status=304),
    ]
    run(cfg)                                    # baseline
    r2 = run(cfg)                               # delivery fails
    assert r2.notify_errors and [f.item.id for f in r2.findings] == ["b"]
    assert sess.seen_headers[-1].get("If-None-Match") == '"v1"'
    r3 = run(cfg)                               # retried and delivered
    assert sess.seen_headers[-1].get("If-None-Match") == '"v1"'  # v2 was held back
    assert not r3.notify_errors and [f.item.id for f in r3.findings] == ["b"]
    r4 = run(cfg)                               # now committed
    assert sess.seen_headers[-1].get("If-None-Match") == '"v2"'
    assert r4.findings == [] and len(calls) == 2


def _digest():
    s = Source(id="s", name="Src <x>", vendor="V&Co", type="feed", url="u")
    items = [Item(id=str(i), title=f"Adv [{i}] <b>|pipe", link=f"https://ex.com/{i}") for i in range(200)]
    return Digest([Finding(s, it) for it in items], [HealthEvent(s, "failing", "boom <script>")])


def test_optional_channels_and_nobody_notified_guard(monkeypatch):
    monkeypatch.setattr(notify.requests, "post", lambda *a, **k: FakeResp(status=200))
    d = _digest()
    slack = {"name": "slack", "type": "webhook", "format": "slack", "url": "", "optional": True}
    teams = {"name": "teams", "type": "webhook", "format": "teams", "url": "", "optional": True}
    errs = send([slack, teams], d)
    assert len(errs) == 1 and "no remote notification channel" in errs[0]
    assert send([slack, {**teams, "url": "https://t"}], d) == []
    # a non-optional channel with no url is an error, not a silent skip
    assert "url is empty" in send([{**slack, "optional": False}], d)[0]


def test_webhook_errors_never_leak_url(monkeypatch):
    import requests as rq

    def boom(*a, **k):
        raise rq.ConnectionError("HTTPSConnectionPool(...): url: /services/T0/B0/SECRET")

    monkeypatch.setattr(notify.requests, "post", boom)
    [err] = send([{"type": "webhook", "format": "slack", "url": "https://hooks/SECRET"}], _digest())
    assert "SECRET" not in err


def test_slack_payload_escaped_and_within_limits():
    p = slack_payload(_digest())
    assert len(p["blocks"]) <= 50
    for b in p["blocks"]:
        if b["type"] == "section":
            assert len(b["text"]["text"]) <= 3000
    body = json.dumps(p)
    assert "<b>" not in body and "&lt;b&gt;" in body and "&amp;Co" in body
    assert "<script>" not in body


def test_teams_payload_size_capped():
    p = teams_payload(_digest())
    assert len(json.dumps(p)) <= notify.TEAMS_MAX_BYTES + 500
    card = p["attachments"][0]["content"]
    assert card["type"] == "AdaptiveCard"
    assert "[" not in card["body"][0]["text"]


def test_post_source_sends_json_body(setup):
    cfg, sess = setup
    posted = []

    def post(url, headers=None, json=None, timeout=None):
        posted.append(json)
        return FakeResp(b'{"data": {"list": [{"documentId": "D1", "title": "t"}]}}')

    sess.post = post
    cfg.sources[0] = Source(id="p", name="P", vendor="V", type="json", url="https://ex.com/api",
                            options={"method": "POST", "body": {"segment": "VC"},
                                     "items_path": "data.list", "id_template": "{documentId}"})
    rep = run(cfg)
    assert posted == [{"segment": "VC"}] and rep.baselined == ["p"]


def test_failing_alert_retried_if_delivery_failed(setup, monkeypatch):
    import requests
    cfg, sess = setup
    cfg.channels = [{"name": "chat", "type": "webhook", "url": "https://hook"}]
    status = iter([500, 200])
    monkeypatch.setattr(notify.requests, "post", lambda *a, **k: FakeResp(status=next(status)))
    sess.queue["https://ex.com/feed"] = [FakeResp(rss("a"))] + [requests.ConnectionError("down")] * 4
    run(cfg)
    run(cfg)                                                   # 1st failure
    r = run(cfg)                                               # threshold, delivery fails
    assert [h.kind for h in r.health] == ["failing"] and r.notify_errors
    assert [h.kind for h in run(cfg).health] == ["failing"]    # re-sent, delivered
    assert run(cfg).health == []                               # not repeated after that
