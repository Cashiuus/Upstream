from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Item:
    """One advisory / release / bulletin discovered at a source."""

    id: str
    title: str
    link: str = ""
    published: str = ""
    summary: str = ""


@dataclass
class Source:
    id: str
    name: str
    vendor: str
    type: str  # feed | json | html
    url: str
    enabled: bool = True
    category: str = "vendor"  # vendor | intel
    min_interval_minutes: int = 0
    include: list[str] = field(default_factory=list)  # regexes; title must match one (if given)
    exclude: list[str] = field(default_factory=list)  # regexes; title must match none
    min_items: int = 1  # fewer extracted items than this = treat as broken extraction
    headers: dict[str, str] = field(default_factory=dict)
    options: dict[str, Any] = field(default_factory=dict)  # type-specific settings

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Source":
        known = {f for f in cls.__dataclass_fields__ if f != "options"}
        base = {k: v for k, v in d.items() if k in known}
        opts = {k: v for k, v in d.items() if k not in known}
        missing = [k for k in ("id", "name", "vendor", "type", "url") if k not in base]
        if missing:
            raise ValueError(f"source {d.get('id', '?')}: missing {', '.join(missing)}")
        if base["type"] not in ("feed", "json", "html"):
            raise ValueError(f"source {base['id']}: unknown type {base['type']!r}")
        return cls(**base, options=opts)


@dataclass
class Finding:
    source: Source
    item: Item


@dataclass
class HealthEvent:
    source: Source
    kind: str  # failing | recovered
    detail: str
