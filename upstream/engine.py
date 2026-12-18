"""Fetch -> extract -> diff -> notify, for all configured sources."""

from __future__ import annotations

import logging
import os
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import requests
import yaml
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from . import __version__
from .extractors import ExtractionError, extract
from .models import Finding, HealthEvent, Item, Source
from .notify import Digest, send
from .store import Store, now

log = logging.getLogger(__name__)

USER_AGENT = f"Mozilla/5.0 (compatible; upstream/{__version__}; security patch watcher)"


# --------------------------------------------------------------------------- config
def _expand_env(obj: Any) -> Any:
    """Replace ${VAR} in strings with environment values (secrets stay out of the yaml)."""
    if isinstance(obj, str):
        return re.sub(r"\$\{(\w+)\}", lambda m: os.environ.get(m.group(1), ""), obj)
    if isinstance(obj, list):
        return [_expand_env(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _expand_env(v) for k, v in obj.items()}
    return obj


@dataclass
class Config:
    sources: list[Source]
    channels: list[dict[str, Any]] = field(default_factory=lambda: [{"type": "console"}])
    db_path: str = "data/state.db"
    failure_threshold: int = 3
    timeout: int = 30
    workers: int = 8
    briefs: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def load(cls, sources_path: str | Path, config_path: str | Path | None) -> "Config":
        raw_sources = yaml.safe_load(Path(sources_path).read_text(encoding="utf-8")) or {}
        sources = [Source.from_dict(s) for s in raw_sources.get("sources", [])]
        ids = [s.id for s in sources]
        dupes = {i for i in ids if ids.count(i) > 1}
        if dupes:
            raise ValueError(f"duplicate source ids: {', '.join(sorted(dupes))}")
        settings: dict[str, Any] = {}
        if config_path and Path(config_path).exists():
            settings = _expand_env(yaml.safe_load(Path(config_path).read_text(encoding="utf-8")) or {})
        return cls(
            sources=sources,
            channels=settings.get("channels", [{"type": "console"}]),
            db_path=settings.get("db_path", "data/state.db"),
            failure_threshold=int(settings.get("failure_threshold", 3)),
            timeout=int(settings.get("timeout", 30)),
            workers=int(settings.get("workers", 8)),
            briefs=settings.get("briefs") or {},
        )


# --------------------------------------------------------------------------- fetching
def make_session() -> requests.Session:
    s = requests.Session()
    retry = Retry(total=2, backoff_factor=2, status_forcelist=(429, 500, 502, 503, 504),
                  allowed_methods=("GET", "POST"))  # POST sources are read-only queries
    s.mount("https://", HTTPAdapter(max_retries=retry))
    s.mount("http://", HTTPAdapter(max_retries=retry))
    s.headers["User-Agent"] = USER_AGENT
    return s


@dataclass
class FetchResult:
    source: Source
    status: str  # ok | not_modified | error
    items: list[Item] = field(default_factory=list)
    etag: str | None = None
    last_modified: str | None = None
    error: str = ""


def fetch_and_extract(session: requests.Session, src: Source, etag: str | None,
                      last_modified: str | None, timeout: int) -> FetchResult:
    headers = {"Accept": "application/json" if src.type == "json" else "*/*", **src.headers}
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified
    try:
        method = str(src.options.get("method", "GET")).upper()
        if method == "POST":
            # some vendor portals only expose their advisory list as a POST query API
            r = session.post(src.url, headers=headers, json=src.options.get("body"), timeout=timeout)
        else:
            r = session.get(src.url, headers=headers, timeout=timeout)
        if r.status_code == 304:
            return FetchResult(src, "not_modified", etag=etag, last_modified=last_modified)
        r.raise_for_status()
        items = extract(src, r.content, r.url)
    except (requests.RequestException, ExtractionError) as exc:
        return FetchResult(src, "error", error=f"{type(exc).__name__}: {exc}"[:500])
    except Exception as exc:  # parser bugs etc. - never kill the whole run
        log.exception("unexpected error on %s", src.id)
        return FetchResult(src, "error", error=f"{type(exc).__name__}: {exc}"[:500])

    if len(items) < src.min_items:
        return FetchResult(src, "error",
                           error=f"extracted {len(items)} items (< min_items={src.min_items}); "
                                 "page/feed layout may have changed")
    return FetchResult(src, "ok", items=items, etag=r.headers.get("ETag"),
                       last_modified=r.headers.get("Last-Modified"))


def apply_filters(src: Source, items: list[Item]) -> list[Item]:
    inc = [re.compile(p, re.I) for p in src.include]
    exc = [re.compile(p, re.I) for p in src.exclude]
    out = []
    for it in items:
        hay = f"{it.title} {it.summary}"
        if inc and not any(p.search(hay) for p in inc):
            continue
        if any(p.search(hay) for p in exc):
            continue
        out.append(it)
    return out


def _due(src: Source, last_checked: str | None, force: bool) -> bool:
    if force or not src.min_interval_minutes or not last_checked:
        return True
    last = datetime.fromisoformat(last_checked)
    return datetime.now(timezone.utc) - last >= timedelta(minutes=src.min_interval_minutes)


# --------------------------------------------------------------------------- run
@dataclass
class RunReport:
    checked: int = 0
    skipped: int = 0
    baselined: list[str] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    health: list[HealthEvent] = field(default_factory=list)
    notify_errors: list[str] = field(default_factory=list)
    briefs: Any = None  # brief.BriefSummary when briefs ran


def run(cfg: Config, only: list[str] | None = None, force: bool = False,
        notify: bool = True) -> RunReport:
    report = RunReport()
    store = Store(cfg.db_path)
    try:
        sources = [s for s in cfg.sources if (s.id in only if only else s.enabled)]
        if only:
            unknown = set(only) - {s.id for s in sources}
            if unknown:
                raise ValueError(f"unknown source id(s): {', '.join(sorted(unknown))}")

        todo = []
        for s in sources:
            st = store.state(s.id)
            if _due(s, st["last_checked"], force):
                todo.append((s, st))
            else:
                report.skipped += 1

        session = make_session()
        with ThreadPoolExecutor(max_workers=cfg.workers) as pool:
            futures = [
                pool.submit(fetch_and_extract, session, s,
                            st["etag"] if st["baselined"] else None,
                            st["last_modified"] if st["baselined"] else None, cfg.timeout)
                for s, st in todo
            ]
            results = [f.result() for f in futures]

        pending: dict[str, tuple[list[Item], str | None, str | None]] = {}
        for (src, st), res in zip(todo, results):
            report.checked += 1
            ts = now()
            if res.status == "error":
                fails = st["consecutive_failures"] + 1
                report.errors[src.id] = res.error
                log.warning("%s: %s (failure %d)", src.id, res.error, fails)
                if fails >= cfg.failure_threshold and not st["failing_notified"]:
                    # flagged as notified only after delivery succeeds (below)
                    report.health.append(HealthEvent(src, "failing",
                                                     f"{fails} consecutive failures: {res.error}"))
                store.update_state(src.id, last_checked=ts, consecutive_failures=fails,
                                   last_error=res.error)
                continue

            if st["failing_notified"]:
                report.health.append(HealthEvent(src, "recovered", "source is responding again"))
            store.update_state(src.id, last_checked=ts, last_success=ts, consecutive_failures=0,
                               failing_notified=0, last_error=None)
            if res.status == "not_modified":
                continue

            items = apply_filters(src, res.items)
            new = store.unseen(src.id, items)
            store.update_state(src.id, last_item_count=len(res.items))
            if not st["baselined"]:
                store.mark_seen(src.id, new)
                store.update_state(src.id, baselined=1, etag=res.etag, last_modified=res.last_modified)
                report.baselined.append(src.id)
                log.info("%s: baselined %d existing items (no alert)", src.id, len(new))
                continue
            if new:
                log.info("%s: %d new item(s)", src.id, len(new))
                report.findings.extend(Finding(src, it) for it in new)
                pending[src.id] = (new, res.etag, res.last_modified)
            else:
                store.update_state(src.id, etag=res.etag, last_modified=res.last_modified)

        digest = Digest(report.findings, report.health)
        if notify and digest:
            report.notify_errors = send(cfg.channels, digest)
        # Findings (and the cache validators of their sources) are only committed
        # once delivered. If any channel failed, the next run re-fetches in full and
        # re-sends (possibly duplicating on channels that worked) rather than losing
        # an alert. --no-notify records them deliberately.
        if not report.notify_errors:
            for sid, (its, etag, last_mod) in pending.items():
                store.mark_seen(sid, its)
                store.update_state(sid, etag=etag, last_modified=last_mod)
            for h in report.health:
                if h.kind == "failing":
                    store.update_state(h.source.id, failing_notified=1)

        # Briefs only after the alert itself was delivered: if delivery failed, the
        # findings are re-sent next run and would otherwise be briefed twice.
        if notify and not report.notify_errors and report.findings and cfg.briefs.get("enabled"):
            from .brief import BriefSummary, run_auto
            try:
                report.briefs = run_auto(cfg.briefs, store, report.findings, cfg.channels)
            except Exception as exc:  # never let briefing break monitoring
                log.exception("brief generation crashed")
                report.briefs = BriefSummary(disabled_reason=f"crashed: {type(exc).__name__}: {exc}"[:300])
    finally:
        store.close()
    return report
