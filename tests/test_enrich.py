from types import SimpleNamespace as NS

from upstream import brief as B
from upstream import enrich

RECORD = {"containers": {
    "cna": {"providerMetadata": {"shortName": "palo_alto"},
            "metrics": [{"cvssV4_0": {"baseScore": 10, "baseSeverity": "CRITICAL"}}]},
    "adp": [{"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": [
        {"other": {"type": "ssvc", "content": {"options": [
            {"Exploitation": "active"}, {"Automatable": "yes"}, {"Technical Impact": "total"}]}}},
        {"other": {"type": "kev", "content": {"dateAdded": "2024-04-12"}}}]}]}}


def test_cve_ids_ordered_unique_capped():
    texts = ["cve-2026-1 - HIGH", "https://x/CVE-2026-0002", "CVE-2026-0001 again"]
    assert enrich.cve_ids(["cve-2026-1001 a", "CVE-2026-1002", "cve-2026-1001"]) == \
        ["CVE-2026-1001", "CVE-2026-1002"]
    assert enrich.cve_ids([f"CVE-2026-{1000 + i}" for i in range(30)], limit=3) == \
        ["CVE-2026-1000", "CVE-2026-1001", "CVE-2026-1002"]
    assert enrich.cve_ids(texts) == ["CVE-2026-0002", "CVE-2026-0001"]


def test_parse_record_and_render():
    f = enrich.parse_record(RECORD)
    assert f == {"cvss": "10 CRITICAL (CVSS 4.0), from palo_alto",
                 "ssvc": "Exploitation: active, Automatable: yes, Technical Impact: total",
                 "kev": "listed 2024-04-12"}
    assert enrich.parse_record({"containers": {"cna": {}}}) == {"kev": "not listed"}
    out = enrich.render({"CVE-2024-3400": f})
    assert out.startswith("- CVE-2024-3400: CVSS 10 CRITICAL") and "CISA KEV: listed 2024-04-12" in out


def test_lookup_skips_failures():
    def get(url, **kw):
        if url.endswith("CVE-2026-0002"):
            raise OSError("down")
        if url.endswith("CVE-2026-0003"):
            return NS(status_code=404)
        return NS(status_code=200, json=lambda: RECORD)

    got = enrich.lookup(["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"], get=get)
    assert list(got) == ["CVE-2026-0001", "CVE-2026-0003"]                # 0002: unknown, left out
    assert enrich.render({"CVE-2026-0003": got["CVE-2026-0003"]}) == \
        "- CVE-2026-0003: no public CVE record yet (NVD will not have it either)"


def test_facts_reach_the_prompt_and_tools_are_capped(monkeypatch):
    from test_brief import FakeClient, resp

    monkeypatch.setattr(enrich, "lookup", lambda cves: {c: {"kev": "not listed"} for c in cves})
    client = FakeClient([resp("end_turn", text="**[P3: High] V - X**\\nbody")])
    B.generate(B.BriefRequest("V", ["https://v/CVE-2026-1001"], ["CVE-2026-1001 - HIGH - thing"]), client=client)
    call = client.calls[0]
    prompt = call["messages"][0]["content"]
    assert "<cve_facts>\n- CVE-2026-1001: CVSS not in record; CISA KEV: not listed\n</cve_facts>" in prompt
    fetch = next(t for t in call["tools"] if t["name"] == "web_fetch")
    assert fetch["max_content_tokens"] == B.MAX_PAGE_TOKENS and fetch["max_uses"] == B.FETCH_BUDGET
