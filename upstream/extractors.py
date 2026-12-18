"""Turn a fetched document into a list of Items, per source type."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from urllib.parse import urljoin

import feedparser
from bs4 import BeautifulSoup

from .models import Item, Source


class ExtractionError(Exception):
    pass


class _SafeDict(dict):
    """format_map helper: missing keys render as empty strings."""

    def __missing__(self, key: str) -> str:
        return ""


def _fmt(template: str, data: dict[str, Any]) -> str:
    flat = {k: (", ".join(map(str, v)) if isinstance(v, list) else v) for k, v in data.items()}
    return template.format_map(_SafeDict(flat)).strip()


def _clean(text: str, limit: int = 400) -> str:
    text = re.sub(r"<[^>]+>", " ", text or "")
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit] + ("..." if len(text) > limit else "")


def extract(source: Source, body: bytes, final_url: str) -> list[Item]:
    fn = {"feed": _feed, "json": _json, "html": _html}[source.type]
    items = fn(source, body, final_url)
    # de-duplicate on id, preserving order
    seen: set[str] = set()
    out = []
    for it in items:
        if it.id and it.id not in seen:
            seen.add(it.id)
            out.append(it)
    return out


# --------------------------------------------------------------------------- feed
def _feed(source: Source, body: bytes, final_url: str) -> list[Item]:
    parsed = feedparser.parse(body)
    if parsed.bozo and not parsed.entries:
        raise ExtractionError(f"not a parseable feed: {parsed.get('bozo_exception')}")
    # id_from: "guid" (default) | "link" | "title" - use link/title when a feed's
    # guids are unstable (e.g. carry an edit timestamp)
    id_from = source.options.get("id_from", "guid")
    items = []
    for e in parsed.entries:
        link = e.get("link", "")
        ident = {"link": link, "title": e.get("title", "")}.get(id_from) or e.get("id") or link or e.get("title", "")
        items.append(
            Item(
                id=str(ident),
                title=_clean(e.get("title", ""), 200),
                link=link,
                published=e.get("published", e.get("updated", "")),
                summary=_clean(e.get("summary", "")),
            )
        )
    return items


# --------------------------------------------------------------------------- json
def _walk(data: Any, path: str) -> Any:
    for part in [p for p in path.split(".") if p]:
        if isinstance(data, dict):
            data = data.get(part)
        elif isinstance(data, list) and part.isdigit():
            data = data[int(part)]
        else:
            raise ExtractionError(f"items_path segment {part!r} not found")
    return data


def _json(source: Source, body: bytes, final_url: str) -> list[Item]:
    """Options:
    items_path:     dotted path to the list (or dict) of records; "" = document root
    id_template:    e.g. "{cveID}"; dict-valued collections also expose "{_key}"
    title_template: e.g. "{ID} {title}"
    link_template:  e.g. "https://example.com/{ID}"; defaults to the source url
    date_field:     optional field name for the published date
    """
    o = source.options
    try:
        data = json.loads(body)
    except ValueError as exc:
        raise ExtractionError(f"invalid JSON: {exc}") from exc
    coll = _walk(data, o.get("items_path", ""))
    if isinstance(coll, dict):
        records = [{"_key": k, **(v if isinstance(v, dict) else {"value": v})} for k, v in coll.items()]
    elif isinstance(coll, list):
        records = [r if isinstance(r, dict) else {"value": r} for r in coll]
    else:
        raise ExtractionError("items_path does not point at a list or object")

    id_t = o.get("id_template", "{id}")
    title_t = o.get("title_template", id_t)
    link_t = o.get("link_template", "")
    items = []
    for r in records:
        items.append(
            Item(
                id=_fmt(id_t, r),
                title=_clean(_fmt(title_t, r), 200),
                link=_fmt(link_t, r) if link_t else final_url,
                published=str(r.get(o.get("date_field", ""), "") or ""),
            )
        )
    return items


# --------------------------------------------------------------------------- html
def _html(source: Source, body: bytes, final_url: str) -> list[Item]:
    """Options:
    mode:          "regex" (default) | "links" | "hash"
    select:        optional CSS selector to scope extraction to part of the page
    pattern:       regex for mode=regex (applied to visible text), each unique match = one item
                   default: CVE ids
    href_pattern:  regex for mode=links, filters anchor hrefs (absolute URL)
    """
    o = source.options
    soup = BeautifulSoup(body, "html.parser")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    scope = soup
    if o.get("select"):
        scope = soup.select_one(o["select"])
        if scope is None:
            raise ExtractionError(f"selector {o['select']!r} matched nothing (page layout changed?)")

    mode = o.get("mode", "regex")
    if mode == "regex":
        pattern = re.compile(o.get("pattern", r"CVE-\d{4}-\d{4,}"))
        text = scope.get_text(" ")
        matches = []
        for m in pattern.finditer(text):
            val = m.group(1) if m.groups() else m.group(0)
            matches.append(val)
        return [Item(id=v, title=f"{source.name}: {v}", link=final_url) for v in matches]

    if mode == "links":
        href_re = re.compile(o.get("href_pattern", ".*"))
        items = []
        for a in scope.select("a[href]"):
            href = urljoin(final_url, a["href"]).split("#")[0]
            if not href_re.search(href):
                continue
            text = _clean(a.get_text(" "), 200) or href
            # link text alone is often just "December" or "January 13"
            items.append(Item(id=href, title=f"{source.name}: {text}", link=href))
        return items

    if mode == "hash":
        text = re.sub(r"\s+", " ", scope.get_text(" ")).strip()
        digest = hashlib.sha256(text.encode()).hexdigest()[:16]
        return [Item(id=f"hash:{digest}", title=f"{source.name}: page content changed", link=final_url)]

    raise ExtractionError(f"unknown html mode {mode!r}")
