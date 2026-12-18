"""SQLite state: what we've seen per source, and per-source health/caching info."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .models import Item

SCHEMA = """
CREATE TABLE IF NOT EXISTS seen (
    source_id  TEXT NOT NULL,
    item_id    TEXT NOT NULL,
    title      TEXT,
    link       TEXT,
    first_seen TEXT NOT NULL,
    PRIMARY KEY (source_id, item_id)
);
CREATE TABLE IF NOT EXISTS source_state (
    source_id            TEXT PRIMARY KEY,
    baselined            INTEGER NOT NULL DEFAULT 0,
    etag                 TEXT,
    last_modified        TEXT,
    last_checked         TEXT,
    last_success         TEXT,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    failing_notified     INTEGER NOT NULL DEFAULT 0,
    last_error           TEXT,
    last_item_count      INTEGER
);
-- Automatic remediation briefs (metadata only: the brief text is never stored,
-- because the state branch of a public repo is public).
CREATE TABLE IF NOT EXISTS briefs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    created       TEXT NOT NULL,
    vendor        TEXT NOT NULL,
    status        TEXT NOT NULL,  -- pending | generated | failed | skipped_limit | skipped_cooldown
    item_count    INTEGER,
    detail        TEXT,
    cost_usd      REAL
);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: str | Path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.commit()
        self.db.close()

    # ---- source state
    def state(self, source_id: str) -> sqlite3.Row:
        self.db.execute("INSERT OR IGNORE INTO source_state(source_id) VALUES (?)", (source_id,))
        return self.db.execute("SELECT * FROM source_state WHERE source_id=?", (source_id,)).fetchone()

    def update_state(self, source_id: str, **fields) -> None:
        if not fields:
            return
        cols = ", ".join(f"{k}=?" for k in fields)
        self.db.execute(f"UPDATE source_state SET {cols} WHERE source_id=?", (*fields.values(), source_id))
        self.db.commit()

    # ---- seen items
    def unseen(self, source_id: str, items: list[Item]) -> list[Item]:
        known = {
            r[0]
            for r in self.db.execute("SELECT item_id FROM seen WHERE source_id=?", (source_id,))
        }
        return [i for i in items if i.id not in known]

    def mark_seen(self, source_id: str, items: list[Item]) -> None:
        ts = now()
        self.db.executemany(
            "INSERT OR IGNORE INTO seen(source_id, item_id, title, link, first_seen) VALUES (?,?,?,?,?)",
            [(source_id, i.id, i.title, i.link, ts) for i in items],
        )
        self.db.commit()

    def forget(self, source_id: str) -> None:
        """Drop all state for a source so it re-baselines on the next run."""
        self.db.execute("DELETE FROM seen WHERE source_id=?", (source_id,))
        self.db.execute("DELETE FROM source_state WHERE source_id=?", (source_id,))
        self.db.commit()

    # ---- briefs
    BILLABLE = ("pending", "generated", "failed")  # statuses that made (or will make) an API call

    def briefs_since(self, since_iso: str) -> int:
        """API calls made since `since_iso`, failed ones included (they cost money too)."""
        marks = ",".join("?" * len(self.BILLABLE))
        return self.db.execute(
            f"SELECT COUNT(*) FROM briefs WHERE created >= ? AND status IN ({marks})",
            (since_iso, *self.BILLABLE),
        ).fetchone()[0]

    def vendor_briefed_since(self, vendor: str, since_iso: str) -> bool:
        return self.db.execute(
            "SELECT 1 FROM briefs WHERE vendor=? AND created >= ? AND status IN ('pending','generated')",
            (vendor, since_iso),
        ).fetchone() is not None

    def add_brief(self, vendor: str, status: str, item_count: int, detail: str = "") -> int:
        cur = self.db.execute(
            "INSERT INTO briefs(created, vendor, status, item_count, detail) VALUES (?,?,?,?,?)",
            (now(), vendor, status, item_count, detail),
        )
        self.db.commit()
        return cur.lastrowid

    def finish_brief(self, brief_id: int, status: str, detail: str = "", cost_usd: float | None = None) -> None:
        self.db.execute("UPDATE briefs SET status=?, detail=?, cost_usd=? WHERE id=?",
                        (status, detail, cost_usd, brief_id))
        self.db.commit()

    def status_rows(self) -> list[sqlite3.Row]:
        return self.db.execute(
            "SELECT s.*, (SELECT COUNT(*) FROM seen WHERE seen.source_id=s.source_id) AS seen_count "
            "FROM source_state s ORDER BY s.source_id"
        ).fetchall()
