"""Look up per-CVE facts from the public CVE record, so the model doesn't have to.

One small JSON record per CVE (cveawg.mitre.org) carries the vendor's CVSS
score, CISA's SSVC assessment (exploitation / automatable / technical impact)
and CISA's KEV listing. Fetching those here is free; having the model open NVD
pages and the KEV catalog for each CVE was most of a brief's input tokens.

Any lookup that fails is just left out; the model then researches that CVE itself.
"""

from __future__ import annotations

import logging
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

import requests

log = logging.getLogger(__name__)

CVE_API = "https://cveawg.mitre.org/api/cve/{}"
MAX_CVES = 10
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)


def cve_ids(texts: list[str], limit: int = MAX_CVES) -> list[str]:
    """CVE ids in the order they first appear (callers pass most severe first)."""
    out: list[str] = []
    for t in texts:
        for m in _CVE.findall(t or ""):
            c = m.upper()
            if c not in out:
                out.append(c)
                if len(out) >= limit:
                    return out
    return out


def _cvss(metrics: list[dict[str, Any]]) -> str:
    for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
        for m in metrics:
            v = m.get(key)
            if v and v.get("baseScore") is not None:
                sev = v.get("baseSeverity", "")
                return f"{v['baseScore']} {sev}".strip() + f" ({key.replace('cvssV', 'CVSS ').replace('_', '.')})"
    return ""


def parse_record(rec: dict[str, Any]) -> dict[str, str]:
    cont = rec.get("containers", {})
    cna = cont.get("cna", {})
    facts: dict[str, str] = {}
    score = _cvss(cna.get("metrics", []))
    if score:
        facts["cvss"] = f"{score}, from {cna.get('providerMetadata', {}).get('shortName') or 'the CNA'}"
    for adp in cont.get("adp", []):
        for m in adp.get("metrics", []):
            other = m.get("other", {})
            content = other.get("content", {})
            if other.get("type") == "ssvc":
                opts = {k: v for o in content.get("options", []) for k, v in o.items()}
                facts["ssvc"] = ", ".join(f"{k}: {v}" for k, v in opts.items())
            elif other.get("type") == "kev":
                facts["kev"] = f"listed {content.get('dateAdded', '(date not given)')}"
        if "cvss" not in facts:
            score = _cvss(adp.get("metrics", []))
            if score:
                facts["cvss"] = f"{score}, from {adp.get('providerMetadata', {}).get('shortName', 'ADP')}"
    facts.setdefault("kev", "not listed")
    return facts


def lookup(cves: list[str], get: Callable[..., Any] = requests.get) -> dict[str, dict[str, str]]:
    def one(cve: str):
        try:
            r = get(CVE_API.format(cve), timeout=15, headers={"User-Agent": "upstream-monitor"})
            if r.status_code == 404:  # common for a CVE disclosed today: NVD won't have it either
                return cve, {"missing": "yes"}
            if r.status_code != 200:
                return cve, None
            return cve, parse_record(r.json())
        except Exception as exc:  # network or JSON trouble: the model can research it
            log.debug("CVE lookup %s failed: %s", cve, exc)
            return cve, None

    if not cves:
        return {}
    with ThreadPoolExecutor(max_workers=min(5, len(cves))) as pool:
        return {c: f for c, f in pool.map(one, cves) if f}


def render(facts: dict[str, dict[str, str]]) -> str:
    lines = []
    for cve, f in facts.items():
        if f.get("missing"):
            lines.append(f"- {cve}: no public CVE record yet (NVD will not have it either)")
            continue
        parts = [f"CVSS {f['cvss']}" if "cvss" in f else "CVSS not in record",
                 f"CISA KEV: {f['kev']}"]
        if "ssvc" in f:
            parts.append(f"CISA SSVC: {f['ssvc']}")
        lines.append(f"- {cve}: " + "; ".join(parts))
    return "\n".join(lines)
