"""Command line entry point:  python -m upstream <command>"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path

from .engine import Config, RunReport, fetch_and_extract, make_session, run
from .models import Finding, HealthEvent, Item, Source
from .notify import Digest, send
from .store import Store, now


def write_summary(path: str, rep: RunReport) -> None:
    """Heartbeat file: when the last run happened and how it went."""
    run_url = ""
    if os.environ.get("GITHUB_RUN_ID"):
        run_url = (f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/"
                   f"{os.environ.get('GITHUB_REPOSITORY', '')}/actions/runs/{os.environ['GITHUB_RUN_ID']}")
    data = {
        "last_run": now(),
        "status": "notify_failed" if rep.notify_errors else "ok",
        "run_url": run_url,
        "sources_checked": rep.checked,
        "sources_skipped": rep.skipped,
        "new_items": len(rep.findings),
        "baselined": rep.baselined,
        "source_errors": rep.errors,
        "health_events": [{"source": h.source.id, "kind": h.kind, "detail": h.detail} for h in rep.health],
        "notify_errors": rep.notify_errors,
    }
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="upstream", description="Watch vendor security sources for new patches.")
    p.add_argument("--sources", default="sources.yaml", help="source definitions (default: sources.yaml)")
    p.add_argument("--config", default="config.yaml", help="settings/channels (default: config.yaml)")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="check sources, record new items, send notifications")
    r.add_argument("ids", nargs="*", help="only these source ids (default: all enabled)")
    r.add_argument("--force", action="store_true", help="ignore min_interval_minutes")
    r.add_argument("--no-notify", action="store_true", help="record state but send nothing")
    r.add_argument("--summary", metavar="PATH", help="write a JSON run summary (heartbeat) to PATH")

    c = sub.add_parser("check", help="fetch a source and print what it extracts (no state change)")
    c.add_argument("ids", nargs="*", help="source ids (default: all enabled)")
    c.add_argument("-n", type=int, default=5, help="items to show per source")

    sub.add_parser("list", help="list configured sources")
    sub.add_parser("status", help="show per-source health from the state db")

    f = sub.add_parser("forget", help="drop state for a source so it re-baselines")
    f.add_argument("ids", nargs="+")

    sub.add_parser("test-notify", help="send a sample digest to every enabled channel")

    a = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    # Windows consoles default to a legacy code page; don't crash on vendor titles.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")

    cfg = Config.load(a.sources, a.config)

    if a.cmd == "list":
        for s in cfg.sources:
            flag = " " if s.enabled else "-"
            print(f"{flag} {s.id:28} {s.type:5} {s.vendor:18} {s.url}")
        return 0

    if a.cmd == "check":
        session = make_session()
        targets = [s for s in cfg.sources if (s.id in a.ids if a.ids else s.enabled)]
        rc = 0
        for s in targets:
            res = fetch_and_extract(session, s, None, None, cfg.timeout)
            if res.status == "error":
                print(f"[FAIL] {s.id}: {res.error}")
                rc = 1
                continue
            from .engine import apply_filters
            kept = apply_filters(s, res.items)
            print(f"[ OK ] {s.id}: {len(res.items)} extracted, {len(kept)} after filters")
            for it in kept[: a.n]:
                print(f"         - {it.title[:100]}  <{it.link[:90]}>")
        return rc

    if a.cmd == "status":
        st = Store(cfg.db_path)
        rows = st.status_rows()
        st.close()
        print(f"{'source':28} {'seen':>5} {'fails':>5}  last_success               last_error")
        for r in rows:
            print(f"{r['source_id']:28} {r['seen_count']:>5} {r['consecutive_failures']:>5}  "
                  f"{(r['last_success'] or '-'):25}  {(r['last_error'] or '')[:70]}")
        return 0

    if a.cmd == "forget":
        st = Store(cfg.db_path)
        for i in a.ids:
            st.forget(i)
            print(f"forgot {i}")
        st.close()
        return 0

    if a.cmd == "test-notify":
        demo = Source(id="demo", name="Test source", vendor="Upstream", type="feed", url="https://example.com")
        d = Digest([Finding(demo, Item(id="x", title="This is a test notification", link="https://example.com"))],
                   [HealthEvent(demo, "failing", "example health event")])
        errs = send(cfg.channels, d)
        for e in errs:
            print("ERROR", e)
        return 1 if errs else 0

    if a.cmd == "run":
        rep = run(cfg, only=a.ids or None, force=a.force, notify=not a.no_notify)
        logging.info("checked=%d skipped=%d new=%d baselined=%d errors=%d",
                     rep.checked, rep.skipped, len(rep.findings), len(rep.baselined), len(rep.errors))
        for e in rep.notify_errors:
            logging.error("notification failed: %s", e)
        if a.summary:
            write_summary(a.summary, rep)
        # non-zero exit if notifications failed, so a scheduler can surface it
        return 2 if rep.notify_errors else 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
