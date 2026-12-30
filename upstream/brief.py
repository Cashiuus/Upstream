"""Remediation briefs: turn new advisories into a short brief with the Claude API.

Rules for automatic briefs (see README):
  * one brief per vendor per run - every new item from that vendor in the run
    (a monthly rollup, a batch of advisories, several CVEs on one page) is one
    security update and gets a single brief
  * a vendor that got a brief within `vendor_cooldown_hours` gets no new one
    (rollups that trickle in over several runs stay one brief)
  * "intel" sources (CISA KEV) and sources with `brief: false` never trigger one
  * hard cap: `daily_limit` API calls per rolling 24h, failures included
Manual briefs (`python -m upstream brief URL...`) bypass the cap.
"""

from __future__ import annotations

import logging
import os
import re
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import enrich
from . import severity as sev
from .models import Finding

log = logging.getLogger(__name__)

PROMPT_PATH = Path(__file__).resolve().parent.parent / "prompts" / "advisory-brief.md"
DEFAULT_MODEL = "claude-opus-5-5"
DEFAULT_EFFORT = "medium"
MAX_URLS = 8      # links handed to the model per brief (most severe first)
MAX_TITLES = 25   # item titles listed per brief (most severe first)
FETCH_BUDGET = 10   # web_fetch uses per brief: CVSS/KEV/SSVC now come from enrich.py, not page fetches
SEARCH_BUDGET = 3
MAX_PAGE_TOKENS = 25_000  # cap on one fetched page; vendor advisories fit, sprawling portals get cut
MAX_RESUMES = 5   # pause_turn continuations

# USD per million tokens (input, output) - used only for the cost estimate.
PRICES = {
    "claude-opus-5-5": (4.0, 20.0),
    "claude-sonnet-5-5": (2.0, 10.0),
    "claude-haiku-5-5": (0.10, 0.50),
    "claude-opus-5": (5.0, 25.0),
    "claude-opus-4-8": (5.0, 25.0),
}
WEB_SEARCH_USD = 0.01  # per search


class BriefError(Exception):
    def __init__(self, msg: str, cost_usd: float = 0.0):
        super().__init__(msg)
        self.cost_usd = cost_usd


UNAVAILABLE = "BRIEF_UNAVAILABLE"
# Phrases that mean the model is reporting a problem rather than briefing. A brief
# containing them is treated as a failure and never posted.
_ERROR_SIGNS = re.compile(
    r"BRIEF_UNAVAILABLE|tool[ _-]?(use|usage)[ _-]?limit|max_uses|max uses|"
    r"(unable|not able|couldn't|could not|cannot|can't) (?:to )?(open|access|fetch|retrieve|read|load) "
    r"(the |any |all )?(advisor|page|url|link|source)",
    re.I)


def check_brief(text: str) -> str | None:
    """Why `text` isn't a postable brief, or None if it is."""
    if not text:
        return "model returned no text"
    m = re.search(rf"{UNAVAILABLE}:?\s*(.*)", text)
    if m:
        return f"model could not write the brief: {m.group(1).strip()[:200] or 'no reason given'}"
    if not re.match(r"\*\*\[\s*P[1-4]", text):
        return "output does not start with a brief title line"
    m = _ERROR_SIGNS.search(text)
    if m:
        return f"brief reports a research problem ({m.group(0)!r}); not posted"
    return None


@dataclass
class BriefRequest:
    vendor: str
    urls: list[str]
    titles: list[str]
    item_count: int = 0
    batch: str = ""  # "50 new advisories covering 50 CVEs: 2 critical, ..."
    facts: str | None = None  # rendered CVE-record facts; None = look them up in generate()


@dataclass
class BriefResult:
    text: str
    model: str
    input_tokens: int = 0
    output_tokens: int = 0
    web_searches: int = 0
    web_fetches: int = 0

    @property
    def cost_usd(self) -> float:
        pin, pout = PRICES.get(self.model, (5.0, 25.0))
        return round(self.input_tokens / 1e6 * pin + self.output_tokens / 1e6 * pout
                     + self.web_searches * WEB_SEARCH_USD, 4)


# --------------------------------------------------------------------------- grouping
def plan(findings: list[Finding]) -> list[BriefRequest]:
    """One request per vendor, in the order vendors first appear."""
    by_vendor: OrderedDict[str, list[Finding]] = OrderedDict()
    for f in findings:
        if f.source.category == "intel" or f.source.options.get("brief") is False:
            continue
        by_vendor.setdefault(f.source.vendor, []).append(f)

    reqs = []
    for vendor, fs in by_vendor.items():
        # Sources with few items first: a rollup's release note (1 item) is a better
        # starting point than the 100 per-CVE entries published alongside it.
        per_source: OrderedDict[str, list[Finding]] = OrderedDict()
        for f in fs:
            per_source.setdefault(f.source.id, []).append(f)
        # Within that, most severe first, so a big batch's fetch budget goes on what matters.
        ordered = sev.by_severity(f for group in sorted(per_source.values(), key=len) for f in group)
        urls = list(OrderedDict.fromkeys(f.item.link for f in ordered if f.item.link))[:MAX_URLS]
        titles = [f.item.title for f in ordered[:MAX_TITLES]]
        if len(ordered) > MAX_TITLES:
            rest = sev.count_phrase(sev.counts(ordered[MAX_TITLES:]))
            titles.append(f"...and {len(ordered) - MAX_TITLES} more items" + (f" ({rest})" if rest else ""))
        reqs.append(BriefRequest(vendor=vendor, urls=urls, titles=titles, item_count=len(fs),
                                 batch=sev.batch_line(fs) if len(fs) > 1 else ""))
    return reqs


# --------------------------------------------------------------------------- prompt
def load_template(path: Path = PROMPT_PATH) -> str:
    text = path.read_text(encoding="utf-8")
    m = re.search(r"^````markdown\n(.*?)\n````", text, re.S | re.M)
    if not m:
        raise BriefError(f"no ````markdown prompt block found in {path}")
    return m.group(1)


def _fill(template: str, tag: str, value: str) -> str:
    pattern = re.compile(rf"(<{tag}>\n).*?(\n</{tag}>)", re.S)
    if not pattern.search(template):
        raise BriefError(f"prompt template has no <{tag}> block")
    return pattern.sub(lambda m: m.group(1) + value + m.group(2), template, count=1)


def build_prompt(req: BriefRequest, env_notes: str = "", template: str | None = None) -> str:
    t = template if template is not None else load_template()
    t = _fill(t, "advisory_urls", "\n".join(req.urls))
    t = _fill(t, "new_items", "\n".join(f"- {x}" for x in req.titles))
    t = _fill(t, "batch_summary", req.batch)
    t = _fill(t, "cve_facts", req.facts or "")
    t = _fill(t, "environment_notes", env_notes.strip())
    return t


# --------------------------------------------------------------------------- API call
def generate(req: BriefRequest, *, model: str = DEFAULT_MODEL, effort: str = DEFAULT_EFFORT,
             env_notes: str = "", client: Any = None) -> BriefResult:
    """One brief via the Messages API with Anthropic's server-side web tools."""
    if not req.urls:
        raise BriefError("no advisory URLs to brief")
    if client is None:
        import anthropic  # imported lazily so the monitor runs without it

        client = anthropic.Anthropic(timeout=600, max_retries=2)

    if req.facts is None:
        cves = enrich.cve_ids(req.titles + req.urls)
        req.facts = enrich.render(enrich.lookup(cves)) if cves else ""
    tools = [
        {"type": "web_fetch_20260318", "name": "web_fetch", "max_uses": FETCH_BUDGET,
         "max_content_tokens": MAX_PAGE_TOKENS},
        {"type": "web_search_20260318", "name": "web_search", "max_uses": SEARCH_BUDGET},
    ]
    messages: list[dict[str, Any]] = [{"role": "user", "content": build_prompt(req, env_notes)}]
    result = BriefResult(text="", model=model)
    container_id = None

    for _ in range(MAX_RESUMES + 1):
        kwargs: dict[str, Any] = dict(
            model=model,
            max_tokens=32000,
            messages=messages,
            tools=tools,
            output_config={"effort": effort},
            # If the request is declined by a safety classifier (vulnerability
            # research can trip the cyber one), the API retries on a fallback model.
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
        )
        if container_id:
            kwargs["container"] = container_id
        with client.beta.messages.stream(**kwargs) as stream:
            resp = stream.get_final_message()

        u = resp.usage
        result.input_tokens += (u.input_tokens or 0) + (getattr(u, "cache_creation_input_tokens", 0) or 0) \
            + (getattr(u, "cache_read_input_tokens", 0) or 0)
        result.output_tokens += u.output_tokens or 0
        stu = getattr(u, "server_tool_use", None)
        if stu is not None:
            result.web_searches += getattr(stu, "web_search_requests", 0) or 0
            result.web_fetches += getattr(stu, "web_fetch_requests", 0) or 0
        if getattr(resp, "container", None):
            container_id = resp.container.id

        if resp.stop_reason == "pause_turn":
            # server-side tool loop paused; send the response back unchanged to resume
            messages.append({"role": "assistant", "content": resp.content})
            continue
        break
    else:
        raise BriefError(f"turn still paused after {MAX_RESUMES} resumes")

    if resp.stop_reason == "refusal":
        cat = getattr(getattr(resp, "stop_details", None), "category", None)
        raise BriefError(f"model declined the request (category: {cat})", result.cost_usd)
    if resp.stop_reason == "max_tokens":
        raise BriefError("brief was cut off (max_tokens)", result.cost_usd)

    text = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text").strip()
    start = text.find("**[")  # drop any preamble before the brief's title line...
    preamble = text[:start] if start > 0 else ""
    if preamble and UNAVAILABLE not in preamble:
        text = text[start:]
    # ...but a preamble that reports a research problem means the brief is unreliable
    problem = check_brief(text) or (f"model reported a research problem before the brief "
                                    f"({m.group(0)!r}); not posted"
                                    if (m := _ERROR_SIGNS.search(preamble)) else None)
    if problem:
        raise BriefError(problem, result.cost_usd)
    result.text = text
    result.model = getattr(resp, "model", model) or model
    return result


# --------------------------------------------------------------------------- automatic run
@dataclass
class BriefSummary:
    generated: list[dict[str, Any]] = field(default_factory=list)
    failed: dict[str, str] = field(default_factory=dict)
    skipped_limit: list[str] = field(default_factory=list)
    skipped_cooldown: list[str] = field(default_factory=list)
    disabled_reason: str = ""

    @property
    def cost_usd(self) -> float:
        return round(sum(g["cost_usd"] for g in self.generated), 4)

    def as_dict(self) -> dict[str, Any]:
        return {"generated": self.generated, "failed": self.failed,
                "skipped_daily_limit": self.skipped_limit, "skipped_cooldown": self.skipped_cooldown,
                "disabled_reason": self.disabled_reason, "estimated_cost_usd": self.cost_usd}


def manual_command(req: BriefRequest) -> str:
    urls = " ".join(f'"{u}"' for u in req.urls[:5])
    return f'python -m upstream brief --vendor "{req.vendor}" {urls}'


def run_auto(settings: dict[str, Any], store, findings: list[Finding], channels: list[dict[str, Any]],
             generator=generate) -> BriefSummary:

    from .notify import send_brief

    summary = BriefSummary()
    if not settings.get("enabled"):
        summary.disabled_reason = "briefs.enabled is false"
        return summary
    if generator is generate and not os.environ.get("ANTHROPIC_API_KEY"):
        summary.disabled_reason = "ANTHROPIC_API_KEY not set"
        log.warning("briefs enabled but ANTHROPIC_API_KEY is not set; skipping briefs")
        return summary

    reqs = plan(findings)
    if not reqs:
        return summary

    limit = int(settings.get("daily_limit", 5))
    cooldown = float(settings.get("vendor_cooldown_hours", 12))
    nowdt = datetime.now(timezone.utc)
    day_ago = (nowdt - timedelta(hours=24)).isoformat(timespec="seconds")
    cool_since = (nowdt - timedelta(hours=cooldown)).isoformat(timespec="seconds")
    used = store.briefs_since(day_ago)

    todo: list[tuple[int, BriefRequest]] = []
    over_limit: list[BriefRequest] = []
    for req in reqs:
        if cooldown and store.vendor_briefed_since(req.vendor, cool_since):
            store.add_brief(req.vendor, "skipped_cooldown", req.item_count)
            summary.skipped_cooldown.append(req.vendor)
            continue
        if used >= limit:
            store.add_brief(req.vendor, "skipped_limit", req.item_count)
            summary.skipped_limit.append(req.vendor)
            over_limit.append(req)
            continue
        used += 1  # reserve the slot before calling (counts even if it fails)
        todo.append((store.add_brief(req.vendor, "pending", req.item_count), req))

    model = settings.get("model", DEFAULT_MODEL)
    effort = settings.get("effort", DEFAULT_EFFORT)
    env_notes = settings.get("env_notes", "") or ""

    def work(req: BriefRequest):
        try:
            return generator(req, model=model, effort=effort, env_notes=env_notes), None
        except Exception as exc:  # any failure: alert already went out, just report it
            return None, exc

    with ThreadPoolExecutor(max_workers=max(1, len(todo))) as pool:
        outcomes = list(pool.map(lambda t: work(t[1]), todo))

    for (bid, req), (res, err) in zip(todo, outcomes):
        if err is not None:
            detail = f"{type(err).__name__}: {err}"[:300]
            store.finish_brief(bid, "failed", detail, getattr(err, "cost_usd", None))
            summary.failed[req.vendor] = detail
            # log only: nothing goes to chat channels when a brief can't be produced
            log.error("brief for %s failed: %s", req.vendor, detail)
            log.info("to retry by hand: %s", manual_command(req))
            continue
        store.finish_brief(bid, "generated", f"{res.model}", res.cost_usd)
        summary.generated.append({"vendor": req.vendor, "items": req.item_count, "model": res.model,
                                  "cost_usd": res.cost_usd})
        # brief text goes to chat channels only - never to logs or the (public) state branch
        log.info("brief for %s generated (%s, ~$%.2f: %d input / %d output tokens, %d fetches, %d searches)",
                 req.vendor, res.model, res.cost_usd, res.input_tokens, res.output_tokens,
                 res.web_fetches, res.web_searches)
        send_brief(channels, req.vendor, res)

    for r in over_limit:  # log only, like failures
        log.warning("daily brief limit reached (%d per 24h); no brief for %s. To run by hand: %s",
                    limit, r.vendor, manual_command(r))
    return summary


# --------------------------------------------------------------------------- priority / exposure
PRIORITY_STYLE = {
    1: {"label": "P1 Emergency", "emoji": "\U0001F534", "color": "#D0021B", "teams": "attention"},
    2: {"label": "P2 Critical", "emoji": "\U0001F7E0", "color": "#F5A623", "teams": "warning"},
    3: {"label": "P3 High", "emoji": "\U0001F7E1", "color": "#E8B400", "teams": "warning"},
    4: {"label": "P4 Routine", "emoji": "\U0001F535", "color": "#4A90E2", "teams": "accent"},
}
EXPOSURE_CALLOUT = {
    "Internet-facing": "INTERNET-FACING PRODUCT: deployed on the network edge by design, so exposed "
                       "instances are directly reachable by attackers. Patch internet-facing systems first.",
    "Often internet-facing": "COMMONLY INTERNET-FACING: often exposed to the internet. Check for "
                             "internet-reachable instances and patch those first.",
}
_EXPOSURES = ("Often internet-facing", "Internet-facing", "Internal", "Endpoint")


def classify(text: str) -> tuple[int | None, str | None]:
    """Read the priority (1-4) and internet-exposure class from a brief's header lines."""
    head = text[:800]
    m = re.search(r"\[\s*P([1-4])\b", head)
    priority = int(m.group(1)) if m else None
    exposure = None
    m = re.search(r"Internet exposure:\W*(" + "|".join(_EXPOSURES) + r")", head, re.I)
    if m:
        exposure = next(e for e in _EXPOSURES if e.lower() == m.group(1).lower())
    return priority, exposure


# --------------------------------------------------------------------------- chat formatting
def _table_to_bullets(lines: list[str]) -> list[str]:
    """Markdown tables don't render in Slack or Teams text; turn rows into bullets."""
    rows = [[c.strip() for c in ln.strip().strip("|").split("|")] for ln in lines]
    if len(rows) >= 2 and all(re.fullmatch(r":?-{2,}:?", c) for c in rows[1] if c):
        header, body = rows[0], rows[2:]
    else:
        header, body = [], rows
    out = []
    for r in body:
        if header:
            parts = [f"{h}: {v}" for h, v in zip(header, r) if v]
        else:
            parts = [v for v in r if v]
        out.append("- " + " · ".join(parts))
    return out


def flatten_tables(md: str) -> str:
    out: list[str] = []
    buf: list[str] = []
    for line in md.splitlines():
        if line.lstrip().startswith("|"):
            buf.append(line)
            continue
        if buf:
            out.extend(_table_to_bullets(buf))
            buf = []
        out.append(line)
    if buf:
        out.extend(_table_to_bullets(buf))
    return "\n".join(out)


def to_slack_mrkdwn(md: str) -> str:
    text = flatten_tables(md)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"^#{1,6}\s*(.+)$", r"**\1**", text, flags=re.M)
    text = re.sub(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", lambda m: f"<{m.group(2)}|{m.group(1)}>", text)
    text = re.sub(r"\*\*(.+?)\*\*", "\x00\\1\x00", text)                      # bold -> placeholder
    text = re.sub(r"(?<![\w*])\*(?!\s)([^*\n]+?)(?<!\s)\*(?![\w*])", r"_\1_", text)  # italic
    text = text.replace("\x00", "*")
    text = re.sub(r"^(\s*)- ", "\\1\u2022 ", text, flags=re.M)
    return text


def to_teams_markdown(md: str) -> str:
    text = flatten_tables(md)
    return re.sub(r"^#{1,6}\s*(.+)$", r"**\1**", text, flags=re.M)
