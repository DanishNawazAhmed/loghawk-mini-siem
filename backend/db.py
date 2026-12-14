"""SQLite storage for the SIEM. Schema and helper functions follow PLAN.md."""
import hashlib
import json
import os
import sqlite3
import threading
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = Path(os.environ.get("SIEM_DB", BASE_DIR / "backend" / "siem.db"))
_lock = threading.RLock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source_type TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    source_ip TEXT,
    is_external_ip INTEGER NOT NULL DEFAULT 0,
    username TEXT,
    hostname TEXT,
    message TEXT NOT NULL,
    raw_log TEXT NOT NULL,
    process TEXT,
    command_line TEXT,
    event_code TEXT,
    extra TEXT NOT NULL DEFAULT '{}',
    fingerprint TEXT NOT NULL UNIQUE,
    ingested_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_source ON events(source_type);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(source_ip);
CREATE INDEX IF NOT EXISTS idx_events_user ON events(username);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);

CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
    message, raw_log, content='events', content_rowid='id'
);
CREATE TRIGGER IF NOT EXISTS events_fts_ai AFTER INSERT ON events BEGIN
    INSERT INTO events_fts(rowid, message, raw_log) VALUES (new.id, new.message, new.raw_log);
END;
CREATE TRIGGER IF NOT EXISTS events_fts_ad AFTER DELETE ON events BEGIN
    INSERT INTO events_fts(events_fts, rowid, message, raw_log)
    VALUES ('delete', old.id, old.message, old.raw_log);
END;
-- ingested_at: when LogHawk stored the event (UTC, milliseconds). Set by a trigger so every
-- writer gets it, including the rule engine's direct inserts.
CREATE TRIGGER IF NOT EXISTS events_ingested_ai AFTER INSERT ON events
WHEN new.ingested_at IS NULL BEGIN
    UPDATE events SET ingested_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = new.id;
END;

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL,
    rule_title TEXT NOT NULL,
    severity TEXT NOT NULL,
    mitre_id TEXT,
    mitre_name TEXT,
    description TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    source_ip TEXT,
    username TEXT,
    hostname TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 0,
    summary TEXT NOT NULL DEFAULT '',
    event_ids TEXT NOT NULL DEFAULT '[]',
    dedupe_key TEXT NOT NULL UNIQUE,
    created_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
-- created_at: when the alert was first raised (UTC, milliseconds). Set by a trigger.
CREATE TRIGGER IF NOT EXISTS alerts_created_ai AFTER INSERT ON alerts
WHEN new.created_at IS NULL BEGIN
    UPDATE alerts SET created_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = new.id;
END;

CREATE TABLE IF NOT EXISTS rule_state (
    rule_id TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

EVENT_COLUMNS = (
    "timestamp", "source_type", "event_type", "severity", "source_ip",
    "is_external_ip", "username", "hostname", "message", "raw_log",
    "process", "command_line", "event_code", "extra", "fingerprint",
)
ALERT_COLUMNS = (
    "rule_id", "rule_title", "severity", "mitre_id", "mitre_name", "description", "status",
    "source_ip", "username", "hostname", "first_seen", "last_seen", "event_count",
    "summary", "event_ids", "dedupe_key",
)
# Columns added after the first release. Older databases get them on startup (before the
# schema script runs, so the triggers can rely on them).
MIGRATIONS = {
    "events": {"ingested_at": "TEXT"},
    "alerts": {"mitre_name": "TEXT", "description": "TEXT", "created_at": "TEXT"},
}


def set_db_path(path):
    global DB_PATH
    DB_PATH = Path(path)


def connect():
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    with _lock:
        conn = connect()
        try:
            existed = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE name = 'events_fts'").fetchone() is not None
            for table, columns in MIGRATIONS.items():
                if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                                (table,)).fetchone() is None:
                    continue  # fresh database: the schema script creates the table
                have = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
                for column, kind in columns.items():
                    if column not in have:
                        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
            conn.executescript(SCHEMA)
            if not existed:
                # Existing events were stored before the FTS index; index them now.
                conn.execute("INSERT INTO events_fts(events_fts) VALUES ('rebuild')")
            conn.commit()
        finally:
            conn.close()


def fts_match_expression(words):
    """Turn free-text words into a safe FTS5 query: each word quoted, prefix match, all required."""
    return " ".join('"' + w.replace('"', '""') + '"*' for w in words)


def fingerprint_for(source_type, raw_log):
    return hashlib.sha256(f"{source_type}\n{raw_log}".encode("utf-8")).hexdigest()


def _row(r):
    return dict(r) if r is not None else None


def insert_event(conn, ev):
    """Insert one normalized event. Returns True if stored, False if duplicate."""
    ev = dict(ev)
    ev.setdefault("fingerprint", fingerprint_for(ev["source_type"], ev["raw_log"]))
    if isinstance(ev.get("extra"), dict):
        ev["extra"] = json.dumps(ev["extra"], sort_keys=True)
    ev.setdefault("extra", "{}")
    cols = ", ".join(EVENT_COLUMNS)
    marks = ", ".join("?" for _ in EVENT_COLUMNS)
    cur = conn.execute(
        f"INSERT OR IGNORE INTO events ({cols}) VALUES ({marks})",
        tuple(ev.get(c) for c in EVENT_COLUMNS),
    )
    return cur.rowcount == 1


def count_events():
    with _lock:
        conn = connect()
        try:
            return conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        finally:
            conn.close()


def get_events_since(last_id: int) -> list:
    with _lock:
        conn = connect()
        try:
            rows = conn.execute(
                "SELECT * FROM events WHERE id > ? ORDER BY id ASC", (last_id,)
            ).fetchall()
            return [_row(r) for r in rows]
        finally:
            conn.close()


def get_events_in_range(start_iso, end_iso, filters=None) -> list:
    filters = filters or {}
    sql = "SELECT * FROM events WHERE timestamp >= ? AND timestamp <= ?"
    params = [start_iso, end_iso]
    for key, column in (("source_type", "source_type"), ("source_ip", "source_ip"),
                        ("username", "username"), ("event_type", "event_type")):
        if filters.get(key):
            sql += f" AND {column} = ?"
            params.append(filters[key])
    sql += " ORDER BY timestamp ASC, id ASC"
    with _lock:
        conn = connect()
        try:
            return [_row(r) for r in conn.execute(sql, params).fetchall()]
        finally:
            conn.close()


def upsert_alert(alert: dict) -> int:
    """Insert an alert, or refresh last_seen, event_count and event_ids if dedupe_key exists."""
    a = dict(alert)
    if isinstance(a.get("event_ids"), (list, tuple)):
        a["event_ids"] = json.dumps(list(a["event_ids"]))
    a.setdefault("event_ids", "[]")
    a.setdefault("status", "open")
    a.setdefault("summary", "")
    a.setdefault("event_count", 0)
    marks = ", ".join("?" for _ in ALERT_COLUMNS)
    cols = ", ".join(ALERT_COLUMNS)
    with _lock:
        conn = connect()
        try:
            conn.execute(
                f"INSERT INTO alerts ({cols}) VALUES ({marks}) "
                "ON CONFLICT(dedupe_key) DO UPDATE SET "
                "last_seen = excluded.last_seen, "
                "event_count = excluded.event_count, "
                "event_ids = excluded.event_ids, "
                "summary = excluded.summary, "
                "mitre_name = COALESCE(excluded.mitre_name, alerts.mitre_name), "
                "description = COALESCE(excluded.description, alerts.description)",
                tuple(a.get(c) for c in ALERT_COLUMNS),
            )
            conn.commit()
            row = conn.execute(
                "SELECT id FROM alerts WHERE dedupe_key = ?", (a["dedupe_key"],)
            ).fetchone()
            return row["id"]
        finally:
            conn.close()


def get_alert_by_dedupe_key(key: str):
    with _lock:
        conn = connect()
        try:
            return _row(conn.execute(
                "SELECT * FROM alerts WHERE dedupe_key = ?", (key,)
            ).fetchone())
        finally:
            conn.close()


def get_rule_state() -> dict:
    with _lock:
        conn = connect()
        try:
            return {r["rule_id"]: bool(r["enabled"]) for r in
                    conn.execute("SELECT rule_id, enabled FROM rule_state").fetchall()}
        finally:
            conn.close()


def set_rule_state(rule_id: str, enabled: bool) -> None:
    with _lock:
        conn = connect()
        try:
            conn.execute(
                "INSERT INTO rule_state (rule_id, enabled) VALUES (?, ?) "
                "ON CONFLICT(rule_id) DO UPDATE SET enabled = excluded.enabled",
                (rule_id, 1 if enabled else 0),
            )
            conn.commit()
        finally:
            conn.close()


def get_meta(key):
    with _lock:
        conn = connect()
        try:
            row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else None
        finally:
            conn.close()


def set_meta(key, value):
    with _lock:
        conn = connect()
        try:
            conn.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, str(value)),
            )
            conn.commit()
        finally:
            conn.close()
