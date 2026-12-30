"""Batch summaries in alerts and briefs, and error text kept out of briefs."""

import json
import re

import pytest

from upstream import brief as B
from upstream import severity as sev
from upstream.models import Finding, Item, Source
from upstream.notify import Digest, slack_payload, summarize, teams_payload

from test_brief import FakeClient, resp

SPRING = Source(id="spring", name="Spring security advisories", vendor="Broadcom / Spring", type="feed",
                url="https://spring.io/security.atom", options={"page": "https://spring.io/security"})
MIX = ["CRITICAL"] * 2 + ["HIGH"] * 6 + ["MEDIUM"] * 38 + ["LOW"] * 4


def spring_batch():
    # medium/low first in feed order, so sorting has to do the work
    levels = MIX[8:] + MIX[:8]
    return [Finding(SPRING, Item(id=f"https://spring.io/security/cve-2026-{1000 + i}",
                                 title=f"cve-2026-{1000 + i} - {lvl} - Thing {i}",
                                 link=f"https://spring.io/security/cve-2026-{1000 + i}"))
            for i, lvl in enumerate(levels)]


@pytest.mark.parametrize("title,expected", [
    ("cve-2026-1 - HIGH - Spring thing", "high"),
    ("VMSA-2026-0001: vCenter update [Critical]", "critical"),
    ("Fix for DoS (Moderate)", "medium"),
    ("Advisory 12 - Severity: Important", "high"),
    ("Fixes high CPU usage in the low-level parser", None),   # prose, not a rating
    ("Stable Channel Update for Desktop", None),
])
def test_severity_from_title(title, expected):
    assert sev.severity(title) == expected


def test_batch_line_counts():
    assert sev.batch_line(spring_batch()) == \
        "50 new advisories covering 50 CVEs: 2 critical, 6 high, 38 medium, 4 low."


def test_large_group_lists_only_critical_and_high():
    v = summarize(spring_batch())
    assert v.headline == "50 new · 2 critical, 6 high, 38 medium, 4 low"
    assert [sev.of(f) for f in v.listed] == ["critical"] * 2 + ["high"] * 6
    assert v.rest == "...and 42 more (38 medium, 4 low)" and v.page == "https://spring.io/security"


def test_small_group_lists_everything_and_unrated_group_lists_a_few():
    assert len(summarize(spring_batch()[:4]).listed) == 4
    plain = [Finding(SPRING, Item(id=str(i), title=f"Release {i}")) for i in range(12)]
    v = summarize(plain)
    assert v.headline == "12 new" and len(v.listed) == 5 and v.rest == "...and 7 more"


def test_chat_payloads_are_short_for_a_50_item_batch():
    d = Digest(spring_batch(), [])
    slack = json.dumps(slack_payload(d))
    teams = json.dumps(teams_payload(d))
    for body in (slack, teams):
        assert body.count("spring.io/security/cve-") == 8            # 2 critical + 6 high
        assert "42 more (38 medium, 4 low)" in body and "view all" in body
        assert "MEDIUM - Thing" not in body
    assert "38 medium" in d.markdown() and d.markdown().count("](https://spring.io/security/cve-") == 8


def test_plan_puts_most_severe_first_and_passes_counts():
    [req] = B.plan(spring_batch())
    assert len(req.urls) == B.MAX_URLS and req.titles[0].split(" - ")[1] == "CRITICAL"
    assert all(" - LOW - " not in u for u in req.titles[:8])
    assert req.batch.startswith("50 new advisories covering 50 CVEs: 2 critical")
    assert "<batch_summary>\n50 new advisories" in B.build_prompt(req)


@pytest.mark.parametrize("text", [
    "BRIEF_UNAVAILABLE: none of the advisory pages could be opened",
    "I couldn't open the advisory pages, so this is from the titles only.\n**[P2: Critical] Spring**",
    "**[P2: Critical] Spring - many CVEs**\nNote: I could not fetch the advisory pages because the tool use "
    "limit was reached.",
    "**[P3: High] X**\nWeb fetch max_uses exceeded for remaining items.",
])
def test_error_output_is_never_posted_as_a_brief(text):
    with pytest.raises(B.BriefError) as e:
        B.generate(B.BriefRequest("V", ["https://a"], []), client=FakeClient([resp("end_turn", text=text)]))
    assert e.value.cost_usd > 0                                       # cost still recorded


def test_good_brief_with_unverified_note_passes():
    text = "**[P2: Critical] Broadcom - Spring: 50 CVEs**\n...\n**Notes**\n- Not verified: CVE-2026-1003"
    r = B.generate(B.BriefRequest("V", ["https://a"], []), client=FakeClient([resp("end_turn", text=text)]))
    assert r.text == text


def test_failed_or_over_limit_brief_sends_nothing_to_chat(tmp_path, monkeypatch, caplog):
    from upstream.store import Store

    sent = []
    monkeypatch.setattr("upstream.notify.send_text", lambda *a, **k: sent.append(a) or [])

    def gen(req, **kw):
        raise B.BriefError("model could not write the brief: tool use limit reached", 0.5)

    other = Source(id="o", name="o", vendor="Other", type="feed", url="u")
    findings = spring_batch() + [Finding(other, Item(id="1", title="x", link="https://o/1"))]
    with caplog.at_level("INFO"):
        s = B.run_auto({"enabled": True, "daily_limit": 1}, Store(tmp_path / "s.db"), findings, [],
                       generator=gen)
    assert "tool use limit" in s.failed["Broadcom / Spring"] and s.skipped_limit == ["Other"]
    assert sent == []
    log = caplog.text
    assert "brief for Broadcom / Spring failed" in log and "daily brief limit reached" in log
    assert log.count("python -m upstream brief") == 2              # retry commands stay in the log


def test_brief_footer_has_no_model_or_cost(monkeypatch):
    from upstream import notify

    posted = []
    monkeypatch.setattr(notify, "_post", lambda url, fmt, payload: posted.append(json.dumps(payload)))
    res = B.BriefResult(text="**[P3: High] V - X**\nbody", model="claude-opus-5-5", input_tokens=100_000)
    chans = [{"type": "webhook", "format": f, "url": "https://h"} for f in ("slack", "teams", "discord", "generic")]
    assert notify.send_brief(chans, "V", res) == []
    for body in posted:
        assert "Verify before taking action." in body
        assert "claude" not in body and "cost" not in body and "AI-generated" not in body
        assert not re.search(r"\$\d", body)
