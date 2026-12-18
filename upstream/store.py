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

    def status_rows(self) -> list[sqlite3.Row]:
        return self.db.execute(
            "SELECT s.*, (SELECT COUNT(*) FROM seen WHERE seen.source_id=s.source_id) AS seen_count "
            "FROM source_state s ORDER BY s.source_id"
        ).fetchall()
