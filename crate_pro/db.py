"""SQLite WAL state store for scan index, SHA-256 AI cache, and 1-click Undo journal."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class CrateDB:
    """Thread-safe lightweight SQLite WAL database for Crate Pro."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Open a connection, commit on success, roll back on error, and always close.

        Closing matters on Windows: an open handle locks the database file and
        blocks deletion (e.g. temp-dir cleanup or the user removing state).
        """
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS ai_cache (
                    sha256 TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    model_id TEXT NOT NULL,
                    prompt_mode TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (sha256, schema_version, model_id, prompt_mode)
                );

                CREATE TABLE IF NOT EXISTS tx_journal (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    batch_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    src_path TEXT NOT NULL,
                    dst_path TEXT,
                    sha256 TEXT,
                    size_bytes INTEGER,
                    status TEXT NOT NULL,
                    undone INTEGER NOT NULL DEFAULT 0,
                    note TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_tx_batch ON tx_journal(batch_id);
                CREATE INDEX IF NOT EXISTS idx_tx_created ON tx_journal(created_at DESC);
                """
            )

    def get_cached_ai(
        self, sha256: str, schema_version: str, model_id: str, prompt_mode: str
    ) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT result_json FROM ai_cache
                WHERE sha256 = ? AND schema_version = ? AND model_id = ? AND prompt_mode = ?
                """,
                (sha256, schema_version, model_id, prompt_mode),
            ).fetchone()
            if not row:
                return None
            return json.loads(row["result_json"])

    def put_cached_ai(
        self,
        sha256: str,
        schema_version: str,
        model_id: str,
        prompt_mode: str,
        result: dict[str, Any],
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO ai_cache
                    (sha256, schema_version, model_id, prompt_mode, result_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (sha256, schema_version, model_id, prompt_mode, json.dumps(result), utc_now_iso()),
            )

    def record_tx(
        self,
        batch_id: str,
        action: str,
        src_path: str,
        dst_path: str | None,
        sha256: str | None,
        size_bytes: int | None,
        status: str,
        note: str = "",
    ) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO tx_journal
                    (batch_id, action, src_path, dst_path, sha256, size_bytes, status, undone, note, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (batch_id, action, src_path, dst_path, sha256, size_bytes, status, note, utc_now_iso()),
            )
            return int(cur.lastrowid)

    def list_history(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM tx_journal ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_tx(self, tx_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM tx_journal WHERE id = ?", (tx_id,)).fetchone()
            return dict(row) if row else None

    def mark_tx_undone(self, tx_id: int, note: str = "") -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE tx_journal SET undone = 1, note = ? WHERE id = ?",
                (note, tx_id),
            )
