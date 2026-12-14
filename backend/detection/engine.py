"""Correlation and detection engine.

`run_detection()` evaluates every enabled YAML rule over the stored events and upserts
alerts. It is idempotent: each alert has a stable dedupe key, so running it again only
updates alerts whose evidence grew (and never resets an analyst's status). The ingest
pipeline calls it after every batch.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
import threading
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

from .rules import (RULES_PATH, SEVERITY_RANK, Rule, RuleError, decode_powershell, decode_url,
                    get_field, load_rules)

log = logging.getLogger("siem.detection")

MAX_EVIDENCE_IDS = 500      # evidence ids stored per alert (event_count keeps the true total)

_lock = threading.Lock()
_cache: dict = {"mtime": None, "rules": [], "error": None}


class DetectionResult(int):
    """int = alerts touched (new + updated), for callers that only want a number."""

    def __new__(cls, new: int = 0, updated: int = 0, by_rule: dict | None = None, events: int = 0):
        obj = super().__new__(cls, new + updated)
        obj.new, obj.updated, obj.by_rule, obj.events = new, updated, by_rule or {}, events
        return obj

    def as_dict(self) -> dict:
        return {"new": self.new, "updated": self.updated, "by_rule": self.by_rule, "events": self.events}


# --- rule loading & enable/disable -----------------------------------------------------

def get_rules(path: Path | str | None = None) -> list[Rule]:
    """Return rules from the YAML file, reloading it automatically when the file changes."""
    path = Path(path or RULES_PATH)
    mtime = path.stat().st_mtime
    if _cache["mtime"] != mtime:
        try:
            _cache["rules"] = load_rules(path)
            _cache["error"] = None
            log.info("Loaded %d detection rules from %s", len(_cache["rules"]), path)
        except (RuleError, OSError, ValueError) as exc:  # keep the last good rule set
            _cache["error"] = str(exc)
            log.error("Rule file error, keeping previous rules: %s", exc)
            if not _cache["rules"]:
                raise
        _cache["mtime"] = mtime
    return _cache["rules"]


def rules_error() -> str | None:
    """Last YAML load error, or None when the rule file is valid."""
    return _cache["error"]


def _ensure_rule_state(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS rule_state "
                 "(rule_id TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1)")


def enabled_map(conn: sqlite3.Connection) -> dict[str, bool]:
    _ensure_rule_state(conn)
    return {r[0]: bool(r[1]) for r in conn.execute("SELECT rule_id, enabled FROM rule_state")}


def set_rule_enabled(conn: sqlite3.Connection, rule_id: str, enabled: bool) -> None:
    if rule_id not in {r.id for r in get_rules()}:
        raise KeyError(rule_id)
    _ensure_rule_state(conn)
    conn.execute("INSERT INTO rule_state(rule_id, enabled) VALUES(?, ?) "
                 "ON CONFLICT(rule_id) DO UPDATE SET enabled = excluded.enabled", (rule_id, int(enabled)))
    conn.commit()


def list_rules(conn: sqlite3.Connection | None = None) -> list[dict]:
    """Rule catalog for the Rules tab: YAML fields + enabled flag + alert counts."""
    with _connection(conn) as c:
        enabled = enabled_map(c)
        counts = {r[0]: (r[1], r[2]) for r in c.execute(
            "SELECT rule_id, COUNT(*), SUM(status != 'closed') FROM alerts GROUP BY rule_id")}
    out = []
    for r in get_rules():
        d = r.to_dict()
        total, open_ = counts.get(r.id, (0, 0))
        d.update(enabled=enabled.get(r.id, True), alert_count=total or 0, open_alert_count=open_ or 0)
        out.append(d)
    return out


def rule_catalog() -> dict[str, dict]:
    """{rule_id: rule dict} - handy for adding descriptions/MITRE names to alerts."""
    return {r.id: r.to_dict() for r in get_rules()}


def mitre_names() -> dict[str, str]:
    """{technique_id: technique name} for every technique referenced by the rules."""
    names: dict[str, str] = {}
    for r in get_rules():
        for m in r.mitre:
            names.setdefault(m["id"], m.get("name", ""))
    return names


# --- connections & event loading ----------------------------------------------------------

class _connection:
    """Use the given connection, a path, or the backend's db.connect()."""

    def __init__(self, target=None):
        self.target, self.owned, self.conn = target, False, None

    def __enter__(self) -> sqlite3.Connection:
        if isinstance(self.target, sqlite3.Connection):
            self.conn = self.target
        else:
            self.owned = True
            if self.target is None:
                import db  # Fade's storage module (backend/db.py)
                self.conn = db.connect()
            else:
                self.conn = sqlite3.connect(str(self.target), timeout=30, check_same_thread=False)
                self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.row_factory = sqlite3.Row
        return self.conn

    def __exit__(self, *exc):
        if self.owned and self.conn is not None:
            self.conn.close()


def parse_ts(value: str | None) -> datetime | None:
    """Parse a stored timestamp (ISO 8601, 'Z' / offset or naive) into local naive time."""
    if not value:
        return None
    text = str(value).strip().replace(" ", "T", 1)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone().replace(tzinfo=None)
    return dt


def load_events(conn: sqlite3.Connection, event_types: set[str] | None) -> list[dict]:
    sql = "SELECT * FROM events"
    params: list = []
    if event_types is not None:
        sql += f" WHERE event_type IN ({', '.join('?' * len(event_types))})"
        params = sorted(event_types)
    events = []
    for row in conn.execute(sql, params):
        e = dict(row)
        e.pop("raw_log", None)
        e["ts"] = parse_ts(e.get("timestamp"))
        if e["ts"] is None:
            continue
        try:
            e["extra"] = json.loads(e.get("extra") or "{}")
        except (TypeError, ValueError):
            e["extra"] = {}
        if not isinstance(e["extra"], dict):
            e["extra"] = {}
        events.append(e)
    events.sort(key=lambda e: (e["ts"], e["id"]))
    return events


# --- correlation helpers ---------------------------------------------------------------------

def _key(event: dict, fields: list[str]) -> tuple:
    return tuple(str(get_field(event, f) or "").lower() for f in fields)


def group_events(events: Iterable[dict], fields: list[str]) -> dict[tuple, list[dict]]:
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for e in events:
        groups[_key(e, fields)].append(e)
    return groups


def find_bursts(events: list[dict], window_minutes: float, threshold: int,
                distinct: str | None = None) -> list[list[dict]]:
    """Split time-sorted events into bursts that reach the threshold inside the window.

    A burst starts when `threshold` events (or distinct values of a field) fall inside
    one window, and keeps growing while the next event is within the window of the
    previous one - so one long attack becomes one alert, not dozens.
    """
    window = timedelta(minutes=window_minutes)
    bursts: list[list[dict]] = []
    n, left, right = len(events), 0, 0

    def reached(lo: int, hi: int) -> bool:
        if distinct:
            values = {str(get_field(e, distinct) or "").lower() for e in events[lo:hi + 1]}
            return len(values - {""}) >= threshold
        return hi - lo + 1 >= threshold

    while right < n:
        while events[right]["ts"] - events[left]["ts"] > window:
            left += 1
        if reached(left, right):
            end = right
            while end + 1 < n and events[end + 1]["ts"] - events[end]["ts"] <= window:
                end += 1
            bursts.append(events[left:end + 1])
            left = right = end + 1
            continue
        right += 1
    return bursts


# --- finding context (values for the title/summary templates) -----------------------------

SCANNER_RE = re.compile(r"(?i)(sqlmap|nikto|nmap|gobuster|dirbuster|dirb|wpscan|masscan|zgrab|nuclei|ffuf|"
                        r"hydra|acunetix|nessus|openvas|wfuzz|feroxbuster)")
ATTACK_PATTERNS = [
    ("SQL injection", re.compile(r"(?i)(union(\s|\+|/\*.*?\*/)+(all\s+)?select|'\s*(or|and)\s*'?\d*'?\s*=|"
                                 r"\bor\s+1\s*=\s*1|sleep\(\d+\)|benchmark\(|information_schema|xp_cmdshell)")),
    ("path traversal", re.compile(r"(?i)((\.\./|\.\.\\){2,}|/etc/(passwd|shadow)|boot\.ini|win\.ini)")),
    ("command injection", re.compile(r"(?i)([;|`]\s*(cat|id|whoami|uname|wget|curl|nc|bash|sh)\b|"
                                     r"\$\((id|whoami|cat)|cmd=|exec=)")),
    ("cross-site scripting", re.compile(r"(?i)<script")),
]


class _SafeDict(dict):
    def __missing__(self, key: str) -> str:
        return "unknown"


def _common(events: list[dict], field: str) -> str | None:
    values = [str(v) for e in events if (v := get_field(e, field)) not in (None, "", "-")]
    return Counter(values).most_common(1)[0][0] if values else None


def _human(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M")


def build_context(rule: Rule, evidence: list[dict], focus: dict | None = None) -> dict:
    """Values used by the YAML templates (times are local, human-readable)."""
    focus = focus or evidence[-1]
    ctx: dict = {
        "count": len(evidence),
        "first_seen": _human(evidence[0]["ts"]),
        "last_seen": _human(evidence[-1]["ts"]),
        "source_ip": focus.get("source_ip") or _common(evidence, "source_ip"),
        "username": focus.get("username") or _common(evidence, "username"),
        "hostname": focus.get("hostname") or _common(evidence, "hostname"),
        "actor": _common(evidence, "extra.actor") or "unknown",
        "group": _common(evidence, "extra.group"),
        "service_name": _common(evidence, "extra.service_name"),
        "command_line": focus.get("command_line") or _common(evidence, "command_line"),
        "ip_kind": "external" if any(e.get("is_external_ip") for e in evidence) else "internal",
    }

    if rule.distinct:
        values = sorted({str(v) for e in evidence if (v := get_field(e, rule.distinct)) not in (None, "", "-")})
        ctx["distinct_count"] = len(values)
        ctx["distinct_values"] = ", ".join(values[:8]) + (f" and {len(values) - 8} more" if len(values) > 8 else "")
        if rule.distinct == "username" and "username" not in rule.group_by:
            ctx["username"] = f"{len(values)} accounts"   # a spray targets many users, not one

    if any(e["event_type"] == "http_request" for e in evidence):
        tools = sorted({m.group(1).lower() for e in evidence
                        if (m := SCANNER_RE.search(str(get_field(e, "user_agent") or "")))})
        ctx["scanner_tools"] = ", ".join(tools) if tools else "none identified - wordlist of missing pages"
        decoded = [str(get_field(e, "url_decoded") or "") for e in evidence]
        kinds = [name for name, rx in ATTACK_PATTERNS if any(rx.search(u) for u in decoded)]
        ctx["attack_types"] = ", ".join(kinds) if kinds else "suspicious payloads"
        ok = 0
        for e in evidence:
            try:
                ok += 200 <= int(get_field(e, "http_status") or 0) < 300
            except (TypeError, ValueError):
                pass
        ctx["status_hint"] = (f"{ok} of them got a successful (2xx) response, so some may have worked."
                              if ok else "None got a successful response, so they probably failed.")

    ctx["decoded_hint"] = ""
    if rule.decode_powershell:
        for e in evidence:
            payload = decode_powershell(e.get("command_line"))
            if payload:
                ctx["decoded"] = payload
                short = payload if len(payload) <= 160 else payload[:157] + "..."
                ctx["decoded_hint"] = f" - decoded payload: {short}"
                break
    return ctx


def render(template: str, ctx: dict) -> str:
    values = _SafeDict({k: ("unknown" if v in (None, "") else v) for k, v in ctx.items()})
    try:
        return template.format_map(values)
    except (ValueError, IndexError, KeyError):
        return template


# --- rule evaluation --------------------------------------------------------------------------

class Finding:
    __slots__ = ("rule", "key", "evidence", "ctx")

    def __init__(self, rule: Rule, key: str, evidence: list[dict], ctx: dict):
        self.rule, self.key, self.evidence, self.ctx = rule, key, evidence, ctx

    @property
    def dedupe_key(self) -> str:
        return f"{self.rule.id}|{self.key}"


def evaluate(rule: Rule, events: list[dict]) -> list[Finding]:
    findings: list[Finding] = []
    if rule.type == "signature":
        matched = [e for e in events if rule.match(e)]
        for key, group in group_events(matched, rule.group_by).items():
            findings.append(Finding(rule, "|".join(key), group, build_context(rule, group, group[0])))

    elif rule.type == "threshold":
        matched = [e for e in events if rule.match(e)]
        for key, group in group_events(matched, rule.group_by).items():
            for burst in find_bursts(group, rule.window_minutes, rule.threshold, rule.distinct):
                findings.append(Finding(rule, f"{'|'.join(key)}|{burst[0]['id']}", burst,
                                        build_context(rule, burst, burst[0])))

    elif rule.type == "sequence":
        relevant = [e for e in events if rule.first(e) or rule.then(e)]
        within = timedelta(minutes=rule.within_minutes)
        for key, group in group_events(relevant, rule.group_by).items():
            failures: list[dict] = []
            for e in group:
                if rule.first(e):
                    failures.append(e)
                    continue
                recent = [f for f in failures if timedelta(0) <= e["ts"] - f["ts"] <= within]
                if recent and find_bursts(recent, rule.window_minutes, rule.threshold):
                    evidence = recent + [e]
                    ctx = build_context(rule, evidence, e)
                    ctx["failure_count"] = len(recent)
                    findings.append(Finding(rule, f"{'|'.join(key)}|{e['id']}", evidence, ctx))
                    failures = []   # these failures are explained by this success
    return findings


# --- alert storage (table owned by backend/db.py) -------------------------------------------

def _alert_columns(conn: sqlite3.Connection) -> set[str]:
    return {r[1] for r in conn.execute("PRAGMA table_info(alerts)")}


def _alert_row(f: Finding, columns: set[str]) -> dict:
    rule, ctx = f.rule, f.ctx
    ids = [e["id"] for e in f.evidence]
    if len(ids) > MAX_EVIDENCE_IDS:
        ids = ids[:MAX_EVIDENCE_IDS // 2] + ids[-MAX_EVIDENCE_IDS // 2:]
    row = {
        "rule_id": rule.id, "rule_title": rule.name, "severity": rule.severity, "mitre_id": rule.mitre_id,
        "source_ip": ctx.get("source_ip"), "username": ctx.get("username"), "hostname": ctx.get("hostname"),
        "first_seen": f.evidence[0]["timestamp"], "last_seen": f.evidence[-1]["timestamp"],
        "event_count": len(f.evidence), "summary": render(rule.summary, ctx),
        "event_ids": json.dumps(ids), "dedupe_key": f.dedupe_key,
        # optional columns, written only if the table has them
        "mitre_name": rule.mitre_name, "description": render(rule.title, ctx),
        "rule_name": rule.name, "fingerprint": f.dedupe_key,
    }
    return {k: v for k, v in row.items() if k in columns}


def _to_utc_str(dt_local: datetime) -> str:
    return dt_local.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def enrich_actor(conn: sqlite3.Connection, f: Finding) -> None:
    """Linux useradd/usermod lines do not say who ran them. Find the sudo command that did
    (same host, mentions the account, up to 10 minutes earlier) and use its user as the actor."""
    if f.ctx.get("actor") not in (None, "", "unknown"):
        return
    for e in f.evidence:
        if not e.get("username") or e.get("source_type") == "windows":
            continue
        row = conn.execute(
            "SELECT username FROM events WHERE event_type = 'sudo_command' AND hostname = ? "
            "AND timestamp BETWEEN ? AND ? AND command_line LIKE ? ORDER BY timestamp DESC LIMIT 1",
            (e.get("hostname"), _to_utc_str(e["ts"] - timedelta(minutes=10)), _to_utc_str(e["ts"]),
             f"%{e['username']}%")).fetchone()
        if row and row[0]:
            f.ctx["actor"] = row[0]
            return


def _upsert(conn: sqlite3.Connection, f: Finding, existing: dict, columns: set[str]) -> str | None:
    row = _alert_row(f, columns)
    old = existing.get(f.dedupe_key)
    if old is None:
        conn.execute(f"INSERT INTO alerts ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
                     tuple(row.values()))
        return "new"
    if (old["event_count"], old["last_seen"], old["summary"]) == (row["event_count"], row["last_seen"], row["summary"]):
        return None
    update = {k: v for k, v in row.items() if k not in ("dedupe_key", "fingerprint")}   # status is never touched
    conn.execute(f"UPDATE alerts SET {', '.join(f'{k} = ?' for k in update)} WHERE dedupe_key = ?",
                 (*update.values(), f.dedupe_key))
    return "updated"


def run_detection(target=None, rules: list[Rule] | None = None) -> DetectionResult:
    """Run all enabled rules and store alerts.

    `target` may be a sqlite3 connection, a database path, or None (uses db.connect()).
    Returns a DetectionResult: an int (alerts touched) with .new, .updated, .by_rule.
    """
    with _lock, _connection(target) as conn:
        rules = rules if rules is not None else get_rules()
        enabled = enabled_map(conn)
        active = [r for r in rules if enabled.get(r.id, True)]
        if not active:
            return DetectionResult()

        types: set[str] | None = set()
        for r in active:
            if r.event_types is None:
                types = None
                break
            types |= r.event_types
        events = load_events(conn, types)

        columns = _alert_columns(conn)
        existing = {r["dedupe_key"]: dict(r) for r in
                    conn.execute("SELECT dedupe_key, event_count, last_seen, summary FROM alerts")}
        new = updated = 0
        by_rule: dict[str, int] = {}
        for rule in active:
            try:
                findings = evaluate(rule, events)
            except Exception:  # one broken rule must not stop the others
                log.exception("Rule %s failed", rule.id)
                continue
            by_rule[rule.id] = len(findings)
            for f in findings:
                if rule.id in ("LH-005", "LH-006"):
                    enrich_actor(conn, f)
                outcome = _upsert(conn, f, existing, columns)
                new += outcome == "new"
                updated += outcome == "updated"
        conn.commit()
        if new or updated:
            log.info("Detection: %d new, %d updated alerts", new, updated)
        return DetectionResult(new, updated, by_rule, len(events))


def worst_severity(values: Iterable[str]) -> str:
    return max(values, key=lambda s: SEVERITY_RANK.get(s, 0), default="low")
