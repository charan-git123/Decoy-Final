"""SQLite persistence layer and audit helper."""
from __future__ import annotations

import logging
import os
import sqlite3
from typing import Any, Sequence

from flask import current_app, has_app_context

from .config import Config
from .util import now

logger = logging.getLogger(__name__)

_DEFAULT_DB_PATH: str = Config.DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  source TEXT NOT NULL,
  asset TEXT NOT NULL,
  event_type TEXT NOT NULL,
  severity TEXT NOT NULL,
  score INTEGER NOT NULL,
  reason TEXT NOT NULL,
  factors TEXT NOT NULL,
  details TEXT NOT NULL,
  canary_id TEXT
);
CREATE INDEX IF NOT EXISTS ix_events_source_ts ON events(source, ts);
CREATE INDEX IF NOT EXISTS ix_events_canary ON events(canary_id);
CREATE TABLE IF NOT EXISTS recommendations(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  source TEXT NOT NULL,
  score INTEGER NOT NULL,
  reason TEXT NOT NULL,
  ufw TEXT NOT NULL,
  iptables TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  reviewed_ts TEXT,
  event_id INTEGER
);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  ref TEXT NOT NULL,
  action TEXT NOT NULL,
  note TEXT,
  actor TEXT
);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  pw_hash TEXT NOT NULL,
  role TEXT NOT NULL,
  created_ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS honey_users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  note TEXT,
  created_ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS canary_tokens(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token TEXT UNIQUE NOT NULL,
  kind TEXT NOT NULL,
  label TEXT NOT NULL,
  created_by TEXT,
  created_ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS intel(
  ip TEXT PRIMARY KEY,
  data TEXT NOT NULL,
  fetched_ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS decoys(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  seed TEXT NOT NULL,
  ip TEXT,
  status TEXT NOT NULL,
  created_ts TEXT NOT NULL,
  burned_ts TEXT,
  reason TEXT
);
"""


def set_db_path(path: str) -> None:
    """Update the fallback SQLite path used when no Flask app context is active."""
    global _DEFAULT_DB_PATH
    _DEFAULT_DB_PATH = path


def _resolve_db_path() -> str:
    if has_app_context() and current_app.config.get("DB_PATH"):
        return str(current_app.config["DB_PATH"])
    return _DEFAULT_DB_PATH


def conn() -> sqlite3.Connection:
    """Open a configured SQLite connection with row access and a lock timeout."""
    db_path = _resolve_db_path()
    parent = os.path.dirname(db_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    connection = sqlite3.connect(db_path, timeout=15.0)
    connection.row_factory = sqlite3.Row
    return connection


def init_db() -> None:
    """Create schema tables, indices, and apply idempotent migrations."""
    connection = conn()
    try:
        with connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.executescript(SCHEMA)
            try:
                connection.execute("ALTER TABLE audit ADD COLUMN actor TEXT")
            except sqlite3.OperationalError:
                pass
    finally:
        connection.close()


def q(sql: str, args: Sequence[Any] = ()) -> list[dict[str, Any]]:
    """Execute a parameterized SELECT query and return rows as dictionaries."""
    connection = conn()
    try:
        return [dict(row) for row in connection.execute(sql, args).fetchall()]
    finally:
        connection.close()


def x(sql: str, args: Sequence[Any] = ()) -> int:
    """Execute a parameterized write statement inside a transaction and return lastrowid."""
    connection = conn()
    try:
        with connection:
            cursor = connection.execute(sql, args)
            return int(cursor.lastrowid or 0)
    finally:
        connection.close()


def audit(ref: str, action: str, note: str = "", actor: str = "system") -> None:
    """Record an immutable audit trail entry."""
    x(
        "INSERT INTO audit(ts, ref, action, note, actor) VALUES(?, ?, ?, ?, ?)",
        (now(), ref, action, note, actor),
    )
