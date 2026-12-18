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
        "briefs": rep.briefs.as_dict() if rep.briefs is not None else None,
    }
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def cmd_brief(a: argparse.Namespace, cfg: Config) -> int:
    from .brief import DEFAULT_EFFORT, DEFAULT_MODEL, BriefError, BriefRequest, generate
    from .notify import send_brief

    env_notes = os.environ.get("UPSTREAM_ENV_NOTES", "")
    if a.env_notes:
        env_notes = Path(a.env_notes).read_text(encoding="utf-8")
    model = a.model or cfg.briefs.get("model") or DEFAULT_MODEL
    effort = a.effort or cfg.briefs.get("effort") or DEFAULT_EFFORT
    vendor = a.vendor or "manual"
    req = BriefRequest(vendor=vendor, urls=a.urls, titles=[], item_count=len(a.urls))
    logging.info("generating brief with %s (effort %s) for %d URL(s)...", model, effort, len(a.urls))
    import anthropic

    try:
        res = generate(req, model=model, effort=effort, env_notes=env_notes)
    except BriefError as exc:
        logging.error("brief failed: %s", exc)
        return 1
    except anthropic.AuthenticationError:
        logging.error("the Anthropic API rejected the credentials; check ANTHROPIC_API_KEY")
        return 1
    except anthropic.RateLimitError:
        logging.error("rate limited by the Anthropic API (after retries); try again later")
        return 1
    except anthropic.APIStatusError as exc:
        logging.error("Anthropic API error %s: %s", exc.status_code, exc.message)
        return 1
    except anthropic.APIConnectionError:
        logging.error("could not reach the Anthropic API; check your network")
        return 1
    except TypeError as exc:
        if "authentication" not in str(exc):
            raise
        logging.error("no Anthropic credentials found. Run `ant auth login`, or set ANTHROPIC_API_KEY "
                      "(PowerShell: $env:ANTHROPIC_API_KEY = Read-Host 'API key')")
        return 1
    print(res.text)
    logging.info("model=%s input_tokens=%d output_tokens=%d web_searches=%d web_fetches=%d est_cost=$%.2f",
                 res.model, res.input_tokens, res.output_tokens, res.web_searches, res.web_fetches, res.cost_usd)
    if a.out:
        Path(a.out).write_text(res.text + "\n", encoding="utf-8")
        logging.info("saved to %s", a.out)
    if a.post:
        errs = send_brief([c for c in cfg.channels if c.get("type") != "console"], vendor, res)
        for e in errs:
            logging.error("post failed: %s", e)
        if errs:
            return 2
    return 0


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

    t = sub.add_parser("test-notify", help="send a sample digest to every enabled channel")
    t.add_argument("--brief", action="store_true",
                   help="send the example remediation brief instead (no API call, no cost)")

    b = sub.add_parser("brief", help="generate a remediation brief for advisory URL(s) with the Claude API "
                                     "(manual: ignores the daily limit)")
    b.add_argument("urls", nargs="+", help="advisory URL(s); several URLs = one update, one brief")
    b.add_argument("--vendor", default="", help="vendor name for the message title")
    b.add_argument("--env-notes", metavar="FILE",
                   help="file with private environment notes (default: $UPSTREAM_ENV_NOTES)")
    b.add_argument("--out", metavar="FILE", help="also save the brief as markdown to FILE")
    b.add_argument("--post", action="store_true", help="also send it to the channels in --config")
    b.add_argument("--model", help="Claude model (default: briefs.model in config, else claude-opus-5-5)")
    b.add_argument("--effort", choices=["low", "medium", "high", "xhigh", "max"],
                   help="effort level (default: briefs.effort in config, else medium)")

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

    if a.cmd == "test-notify" and a.brief:
        from .brief import BriefResult
        from .notify import send_brief

        example = Path(__file__).resolve().parent.parent / "prompts" / "example-brief-nodejs-cve-2026-143945.md"
        text = example.read_text(encoding="utf-8").split("-->", 1)[-1].strip()
        errs = send_brief(cfg.channels, "Node.js (example)", BriefResult(text=text, model="example (no API call)"))
        for e in errs:
            print("ERROR", e)
        return 1 if errs else 0

    if a.cmd == "test-notify":
        demo = Source(id="demo", name="Test source", vendor="Upstream", type="feed", url="https://example.com")
        d = Digest([Finding(demo, Item(id="x", title="This is a test notification", link="https://example.com"))],
                   [HealthEvent(demo, "failing", "example health event")])
        errs = send(cfg.channels, d)
        for e in errs:
            print("ERROR", e)
        return 1 if errs else 0

    if a.cmd == "brief":
        return cmd_brief(a, cfg)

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
