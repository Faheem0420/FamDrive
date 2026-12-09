"""Lightweight thread-safe SQLite wrapper with WAL, busy_timeout, and atomic transactions."""
from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3
import threading

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS pair_tokens (
    token TEXT PRIMARY KEY,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    used INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS shares (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    target_path TEXT NOT NULL,
    label TEXT NOT NULL,
    passcode_hash TEXT,
    max_downloads INTEGER,
    download_count INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    expires_at REAL
);

CREATE TABLE IF NOT EXISTS vault_items (
    id TEXT PRIMARY KEY,
    meta_nonce BLOB NOT NULL,
    meta_ct BLOB NOT NULL,
    size_bytes INTEGER NOT NULL,
    created_at REAL NOT NULL
);
"""


class Database:
    """Thread-safe SQLite connection manager using WAL mode and explicit transactions."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.lock = threading.Lock()
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        if os.name != "nt" and self.db_path.exists():
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass
        self.conn.row_factory = sqlite3.Row
        with self.lock:
            self.conn.execute("PRAGMA busy_timeout=15000;")
            self.conn.execute("PRAGMA journal_mode=WAL;")
            self.conn.execute("PRAGMA secure_delete=ON;")
            self.conn.executescript(SCHEMA)
            self.conn.commit()

    @contextmanager
    def transaction(self):
        """Run a multi-statement DB unit atomically with rollback on any error."""
        with self.lock:
            try:
                yield self.conn
                self.conn.commit()
            except Exception:
                try:
                    self.conn.rollback()
                except sqlite3.Error:
                    pass
                raise

    def execute(self, sql: str, params: tuple = ()) -> int:
        with self.lock:
            try:
                cur = self.conn.execute(sql, params)
                self.conn.commit()
                return cur.rowcount
            except Exception:
                try:
                    self.conn.rollback()
                except sqlite3.Error:
                    pass
                raise

    def fetchone(self, sql: str, params: tuple = ()):
        with self.lock:
            cur = self.conn.execute(sql, params)
            row = cur.fetchone()
            return dict(row) if row is not None else None

    def fetchall(self, sql: str, params: tuple = ()) -> list[dict]:
        with self.lock:
            cur = self.conn.execute(sql, params)
            return [dict(r) for r in cur.fetchall()]

    def get_setting(self, key: str) -> str | None:
        row = self.fetchone("SELECT value FROM settings WHERE key = ?", (key,))
        return row["value"] if row is not None else None

    def set_setting(self, key: str, value: str) -> None:
        self.execute(
            "INSERT INTO settings(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )

    def checkpoint(self) -> None:
        with self.lock:
            try:
                self.conn.execute("PRAGMA wal_checkpoint(PASSIVE);")
            except sqlite3.Error:
                pass

    def close(self) -> None:
        with self.lock:
            try:
                self.conn.execute("PRAGMA wal_checkpoint(PASSIVE);")
            except sqlite3.Error:
                pass
            self.conn.close()
