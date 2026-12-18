"""Read vendor severity and CVE ids from advisory titles, and summarise a batch.

Severity comes only from what the vendor put in the title or summary (e.g.
"cve-2026-1 - HIGH - ...", "... [Critical]", "Severity: Moderate"); nothing is
guessed. Items without one count as "unrated".
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Iterable

from .models import Finding

LEVELS = ("critical", "high", "medium", "low")
RANK = {lvl: i for i, lvl in enumerate(LEVELS)}
_ALIASES = {"critical": "critical", "important": "high", "high": "high",
            "moderate": "medium", "medium": "medium", "low": "low"}
_WORDS = "|".join(_ALIASES)

# Uppercase words ("- HIGH -"), bracketed/parenthesised ("[Critical]"), or
# "severity: high". Plain lowercase prose ("high CPU usage") is not a rating.
_PATTERNS = [
    re.compile(rf"\b({'|'.join(w.upper() for w in _ALIASES)})\b"),
    re.compile(rf"[\[(]\s*({_WORDS})\s*[\])]", re.I),
    re.compile(rf"severity\W{{0,3}}({_WORDS})\b", re.I),
]
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)


def severity(*texts: str) -> str | None:
    for text in texts:
        if not text:
            continue
        for pat in _PATTERNS:
            m = pat.search(text)
            if m:
                return _ALIASES[m.group(1).lower()]
    return None


def of(f: Finding) -> str | None:
    return severity(f.item.title, f.item.summary)


def by_severity(findings: Iterable[Finding]) -> list[Finding]:
    """Most severe first; unrated last; otherwise original order."""
    return sorted(findings, key=lambda f: RANK.get(of(f) or "", len(LEVELS)))


def counts(findings: Iterable[Finding]) -> Counter:
    return Counter(of(f) or "unrated" for f in findings)


def count_phrase(c: Counter) -> str:
    """'2 critical, 6 high, 38 medium, 4 low' (empty if nothing is rated)."""
    if not any(c[lvl] for lvl in LEVELS):
        return ""
    parts = [f"{c[lvl]} {lvl}" for lvl in LEVELS if c[lvl]]
    if c["unrated"]:
        parts.append(f"{c['unrated']} unrated")
    return ", ".join(parts)


def cve_ids(findings: Iterable[Finding]) -> set[str]:
    out: set[str] = set()
    for f in findings:
        out.update(m.upper() for m in CVE_RE.findall(f"{f.item.title} {f.item.link} {f.item.id}"))
    return out


def batch_line(findings: list[Finding]) -> str:
    """'50 new advisories covering 50 CVEs: 2 critical, 6 high, 38 medium, 4 low.'"""
    n = len(findings)
    line = f"{n} new advisor{'y' if n == 1 else 'ies'}"
    ncve = len(cve_ids(findings))
    if ncve:
        line += f" covering {ncve} CVE{'' if ncve == 1 else 's'}"
    phrase = count_phrase(counts(findings))
    return line + (f": {phrase}." if phrase else ".")
