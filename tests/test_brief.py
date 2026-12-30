from types import SimpleNamespace as NS

import pytest

from upstream import brief as B
from upstream.models import Finding, Item, Source
from upstream.store import Store


def src(id_, vendor, category="vendor", **opts):
    return Source(id=id_, name=id_, vendor=vendor, type="feed", url="u", category=category, options=opts)


def f(source, i, link=None):
    return Finding(source, Item(id=str(i), title=f"{source.id} item {i}", link=link or f"https://x/{source.id}/{i}"))


# --------------------------------------------------------------------------- planning
def test_one_brief_per_vendor_rollup_and_skips():
    releases, cves = src("msrc-releases", "Microsoft"), src("msrc-cves", "Microsoft")
    kev, quiet = src("cisa-kev", "CISA", category="intel"), src("noisy", "Noisy", brief=False)
    page = src("apache-httpd", "Apache")
    findings = ([f(cves, i) for i in range(100)] + [f(releases, "Dec-2026")]
                + [f(kev, 1), f(quiet, 1)]
                + [f(page, i, link="https://httpd.example/vulns.html") for i in range(3)])
    reqs = B.plan(findings)
    assert [r.vendor for r in reqs] == ["Microsoft", "Apache"]      # KEV + brief:false skipped
    ms, ap = reqs
    assert ms.item_count == 101
    assert ms.urls[0] == "https://x/msrc-releases/Dec-2026"          # rollup note first
    assert len(ms.urls) == B.MAX_URLS and ms.titles[-1].startswith("...and")
    assert ap.urls == ["https://httpd.example/vulns.html"] and len(ap.titles) == 3  # 3 CVEs, 1 page, 1 brief


def test_build_prompt_fills_blocks():
    t = B.load_template()
    req = B.BriefRequest(vendor="V", urls=["https://a", "https://b"], titles=["CVE-1 thing"])
    p = B.build_prompt(req, env_notes="We run X", template=t)
    assert "<advisory_urls>\nhttps://a\nhttps://b\n</advisory_urls>" in p
    assert "<new_items>\n- CVE-1 thing\n</new_items>" in p
    assert "<environment_notes>\nWe run X\n</environment_notes>" in p
    assert "{ADVISORY_URL}" not in p and "{OPTIONAL" not in p


# --------------------------------------------------------------------------- API call
class FakeStream:
    def __init__(self, resp):
        self.resp = resp

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def get_final_message(self):
        return self.resp


class FakeClient:
    def __init__(self, responses):
        self.responses, self.calls = list(responses), []
        self.beta = NS(messages=NS(stream=self._stream))

    def _stream(self, **kw):
        self.calls.append(kw)
        return FakeStream(self.responses.pop(0))


def resp(stop, text="", container=None, searches=0):
    usage = NS(input_tokens=10_000, output_tokens=1_000, cache_creation_input_tokens=0,
               cache_read_input_tokens=0, server_tool_use=NS(web_search_requests=searches, web_fetch_requests=1))
    content = [NS(type="server_tool_use")] + ([NS(type="text", text=text)] if text else [])
    return NS(stop_reason=stop, content=content, usage=usage, model="claude-opus-5-5",
              container=NS(id=container) if container else None, stop_details=None)


def test_generate_resumes_pause_turn_with_container_and_costs():
    client = FakeClient([resp("pause_turn", container="c1", searches=2),
                         resp("end_turn", text="Here you go:\n**[P1: Emergency] V - X**\nbody", searches=1)])
    r = B.generate(B.BriefRequest("V", ["https://a"], []), client=client)
    assert r.text.startswith("**[P1: Emergency]")                   # preamble stripped
    assert client.calls[1]["container"] == "c1"                    # resumed in same container
    assert client.calls[1]["messages"][-1]["role"] == "assistant"
    assert client.calls[0]["fallbacks"] == "default"
    assert (r.input_tokens, r.output_tokens, r.web_searches) == (20_000, 2_000, 3)
    assert r.cost_usd == pytest.approx(20_000 / 1e6 * 4 + 2_000 / 1e6 * 20 + 0.03)


def test_generate_refusal_and_truncation_raise():
    for stop in ("refusal", "max_tokens"):
        with pytest.raises(B.BriefError):
            B.generate(B.BriefRequest("V", ["https://a"], []), client=FakeClient([resp(stop, text="x")]))


# --------------------------------------------------------------------------- automatic run
def test_daily_limit_cooldown_and_failures(tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr("upstream.notify.send_text", lambda ch, title, md, *a, **k: sent.append(title) or [])
    store = Store(tmp_path / "s.db")
    settings = {"enabled": True, "daily_limit": 5, "vendor_cooldown_hours": 12}

    def gen(req, **kw):
        if req.vendor == "Bad":
            raise B.BriefError("boom")
        return B.BriefResult(text="**[P3: High] brief**", model="claude-opus-5-5", input_tokens=1000)

    vendors = ["V1", "V2", "Bad", "V3", "V4", "V5", "V6"]
    findings = [f(src(f"s{i}", v), i) for i, v in enumerate(vendors)]
    s1 = B.run_auto(settings, store, findings, [], generator=gen)
    assert [g["vendor"] for g in s1.generated] == ["V1", "V2", "V3", "V4"]
    assert list(s1.failed) == ["Bad"]                               # failure still used a slot
    assert s1.skipped_limit == ["V5", "V6"]                         # 5 calls max
    # only the briefs themselves reach chat; failures and the limit go to the log
    assert sent == [f"Remediation brief: {v}" for v in ("V1", "V2", "V3", "V4")]

    s2 = B.run_auto(settings, store, [f(src("x", "V1"), 9), f(src("y", "V9"), 9)], [], generator=gen)
    assert s2.skipped_cooldown == ["V1"]                            # briefed < 12h ago
    assert s2.skipped_limit == ["V9"] and s2.generated == []        # still at the 24h cap


def test_disabled_without_api_key(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    s = B.run_auto({"enabled": True}, Store(tmp_path / "s.db"), [f(src("a", "V"), 1)], [])
    assert s.disabled_reason == "ANTHROPIC_API_KEY not set" and s.generated == []


# --------------------------------------------------------------------------- formatting
BRIEF = """**[P1: Emergency] Node.js – Node.js 26.x: RCE**
*Advisory published: 2026-12-17*

| CVE | Vendor severity | CVSS |
|---|---|---|
| CVE-2026-1 | Critical | 9.8 |

- See [advisory](https://nodejs.org/a?x=1&y=2) <now>"""


def test_slack_and_teams_conversion():
    s = B.to_slack_mrkdwn(BRIEF)
    assert "*[P1: Emergency] Node.js – Node.js 26.x: RCE*" in s
    assert "_Advisory published: 2026-12-17_" in s
    assert "• CVE: CVE-2026-1 · Vendor severity: Critical · CVSS: 9.8" in s
    assert "<https://nodejs.org/a?x=1&amp;y=2|advisory>" in s and "&lt;now&gt;" in s
    assert "|---" not in s
    t = B.to_teams_markdown(BRIEF)
    assert "- CVE: CVE-2026-1 · Vendor severity: Critical · CVSS: 9.8" in t and "|---" not in t


# --------------------------------------------------------------------------- priority colour / exposure callout
from upstream.notify import _slack_message, _teams_message


def test_classify_variants():
    assert B.classify("**[P1: Emergency] X**\n**Internet exposure: Internet-facing**: VPN") == (1, "Internet-facing")
    assert B.classify("**[P2: Critical] X**\nInternet exposure: **often Internet-Facing** - web") == (2, "Often internet-facing")
    assert B.classify("**[P4: Not applicable (verify inventory)] X**\n**Internet exposure: Internal**") == (4, "Internal")
    assert B.classify("no header here") == (None, None)


def test_slack_brief_colour_and_callout():
    md = "**[P1: Emergency] V - X**\n**Internet exposure: Internet-facing**: edge\n\nbody"
    p = _slack_message("Remediation brief: V", md, "foot", {"priority": 1, "exposure": "Internet-facing"})
    assert p["attachments"][0]["color"] == "#D0021B"
    assert p["text"].startswith("\U0001F534 P1 Emergency")              # push notification shows priority
    assert "INTERNET-FACING PRODUCT" in p["blocks"][1]["text"]["text"]   # callout above the body
    q = _slack_message("Remediation brief: V", md, "foot", {"priority": 3, "exposure": "Internal"})
    assert q["attachments"][0]["color"] == "#E8B400" and len(q["blocks"]) == 1   # no callout
    r = _slack_message("Notice", "text")                                 # plain notices unchanged
    assert "attachments" not in r and r["blocks"][0]["type"] == "header"


def test_teams_brief_banner_and_callout():
    body = _teams_message("Remediation brief: V", "x", "", {"priority": 2, "exposure": "Often internet-facing"}
                          )["attachments"][0]["content"]["body"]
    assert body[0]["style"] == "warning" and body[0]["items"][0]["text"].startswith("P2 Critical")
    assert body[1]["style"] == "attention" and "COMMONLY INTERNET-FACING" in body[1]["items"][0]["text"]
