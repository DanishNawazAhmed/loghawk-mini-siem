"""LogHawk SIEM REST API (FastAPI).

Run from the backend folder:
    uvicorn main:app --port 8000
On first start the database is empty, so the simulator seeds 24 hours of sample logs.
Set SIEM_SEED=0 to skip seeding.
"""
import json
import logging
import os
import re
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal, Optional

import yaml
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

import db
import simulator
import tailer
import threat_intel
import winlog
from ingest import ingest_lines, run_detection_safely
from normalize import PARSERS

BASE_DIR = Path(__file__).resolve().parent.parent
RULES_PATH = BASE_DIR / "rules" / "detection_rules.yaml"
FRONTEND_DIST = BASE_DIR / "frontend" / "dist"

SEVERITIES = ("info", "low", "medium", "high", "critical")
ALERT_STATUSES = ("open", "investigating", "closed")
MAX_INGEST_LINES = 5000
# Field names usable as key:value in the search box, mapped to columns.
SEARCH_FIELDS = {
    "ip": ("source_ip", "exact"),
    "user": ("username", "contains"),
    "host": ("hostname", "contains"),
    "source": ("source_type", "exact"),
    "type": ("event_type", "exact"),
    "severity": ("severity", "exact"),
    "code": ("event_code", "exact"),
}

log = logging.getLogger("siem.api")
streamer = simulator.LiveStreamer(interval=2.0)
tail = tailer.Tailer(interval=2.0)
# Live Windows event logs (wevtutil). Opt-in: SIEM_WINLOG=1. Needs Administrator for Security.
winlog_reader = winlog.WinLogReader(interval=5.0)
WINLOG_ENABLED = os.environ.get("SIEM_WINLOG", "0") == "1"
# SIEM_READONLY=1 (public demo, e.g. on Vercel): only GET requests reach the API.
READ_ONLY = os.environ.get("SIEM_READONLY", "0") == "1"


def prepare():
    """Create the schema and seed sample data. Safe to call more than once."""
    db.init_db()
    if os.environ.get("SIEM_SEED", "1") != "0":
        simulator.seed()  # does nothing when the database already has events


@asynccontextmanager
async def lifespan(app: FastAPI):
    prepare()
    if os.environ.get("SIEM_TAIL", "1") != "0":
        tailer.ensure_inbox()
        tail.start()
    if WINLOG_ENABLED:
        winlog_reader.start()
    yield
    winlog_reader.stop()
    tail.stop()
    streamer.stop()


app = FastAPI(title="LogHawk SIEM API", version="1.0.0", lifespan=lifespan)


@app.middleware("http")
async def read_only_guard(request, call_next):
    if READ_ONLY and request.url.path.startswith("/api") and request.method not in ("GET", "HEAD", "OPTIONS"):
        from fastapi.responses import JSONResponse
        return JSONResponse({"detail": "This is a read-only demo. Run it locally to triage alerts, "
                                       "toggle rules or ingest logs."}, status_code=403)
    return await call_next(request)


app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------- helpers ----------

def _query(sql, params=()):
    with db._lock:
        conn = db.connect()
        try:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]
        finally:
            conn.close()


def _scalar(sql, params=()):
    rows = _query(sql, params)
    return list(rows[0].values())[0] if rows else 0


def _execute(sql, params=()):
    with db._lock:
        conn = db.connect()
        try:
            cur = conn.execute(sql, params)
            conn.commit()
            return cur.rowcount
        finally:
            conn.close()


def _iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _event_out(row):
    row = dict(row)
    try:
        row["extra"] = json.loads(row.get("extra") or "{}")
    except json.JSONDecodeError:
        row["extra"] = {}
    return row


def _alert_out(row):
    row = dict(row)
    try:
        row["event_ids"] = [int(i) for i in json.loads(row.get("event_ids") or "[]")]
    except (json.JSONDecodeError, TypeError, ValueError):
        row["event_ids"] = []
    row["mitre_url"] = mitre_url(row.get("mitre_id"))
    return row


def mitre_url(mitre_id):
    """'T1110.001' -> https://attack.mitre.org/techniques/T1110/001/"""
    if not mitre_id:
        return None
    technique = str(mitre_id).split(",")[0].strip()
    if not re.fullmatch(r"T\d{4}(\.\d{3})?", technique):
        return None
    return "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/"


def _like_escape(text):
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _event_where(q, source, start, end):
    """Build a WHERE clause from the search box: field:value tokens plus free text."""
    clauses, params, free_text = [], [], []
    for token in (q or "").split():
        key, sep, value = token.partition(":")
        key = key.lower()
        if sep and key in SEARCH_FIELDS and value:
            column, mode = SEARCH_FIELDS[key]
            if mode == "exact":
                clauses.append(f"{column} = ?")
                params.append(value)
            else:
                clauses.append(f"{column} LIKE ? ESCAPE '\\'")
                params.append(f"%{_like_escape(value)}%")
        else:
            free_text.append(token)
    if free_text:
        # Full-text index (FTS5) over message and raw_log: every word must match.
        clauses.append("id IN (SELECT rowid FROM events_fts WHERE events_fts MATCH ?)")
        params.append(db.fts_match_expression(free_text))
    if source:
        clauses.append("source_type = ?")
        params.append(source)
    if start:
        clauses.append("timestamp >= ?")
        params.append(start)
    if end:
        clauses.append("timestamp <= ?")
        params.append(end)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    return where, params


def _load_rules_yaml():
    """Rules from the YAML file. A broken file returns no rules instead of crashing the API."""
    if not RULES_PATH.exists():
        return []
    try:
        data = yaml.safe_load(RULES_PATH.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        log.error("detection rules file unreadable: %s", exc)
        return []
    rules = data.get("rules", []) if isinstance(data, dict) else data
    return [r for r in rules if isinstance(r, dict) and r.get("id")]


def _rule_out(rule, state, alert_counts, objects=None):
    rid = rule["id"]
    mitre = [m for m in (rule.get("mitre") or []) if isinstance(m, dict)]
    obj = (objects or {}).get(rid)
    return {
        "id": rid,
        "name": rule.get("name"),
        "severity": rule.get("severity"),
        "type": rule.get("type"),
        "log_source": rule.get("log_source"),
        "description": rule.get("description"),
        "mitre": mitre,
        "mitre_id": mitre[0].get("id") if mitre else None,
        "logic_summary": obj.logic_summary() if obj else "",
        "enabled": state.get(rid, True),
        "alert_count": alert_counts.get(rid, 0),
    }


def _find_rule(rule_id):
    for rule in _load_rules_yaml():
        if rule["id"] == rule_id:
            return rule
    return None


def _rule_objects():
    """{rule_id: detection Rule} from the detection package. Empty if the rules can't load."""
    try:
        from detection.engine import get_rules
        return {r.id: r for r in get_rules()}
    except Exception as exc:  # the API keeps working; the Rules tab just shows fewer fields
        log.error("detection rules unavailable: %s", exc)
        return {}


def _rule_catalog():
    """{rule_id: {description, logic_summary, ...}} from the detection package."""
    try:
        from detection.engine import rule_catalog
        return rule_catalog()
    except Exception as exc:
        log.error("rule catalog unavailable: %s", exc)
        return {}


def _mitre_names():
    try:
        from detection.engine import mitre_names
        return mitre_names()
    except Exception as exc:
        log.error("MITRE names unavailable: %s", exc)
        return {}


def _worst(severities):
    """Highest severity in a list, using the detection rank (critical > high > ... > info)."""
    rank = {s: i for i, s in enumerate(SEVERITIES)}  # info=0 ... critical=4
    return max(severities, key=lambda s: rank.get(s, -1), default=None)


# ---------- ingest ----------

class IngestBody(BaseModel):
    source_type: Literal["web", "linux_auth", "windows"]
    lines: list[str] = Field(..., max_length=MAX_INGEST_LINES)


@app.post("/api/ingest")
def ingest(body: IngestBody):
    if body.source_type not in PARSERS:
        raise HTTPException(400, "unknown source_type")
    result = ingest_lines(body.source_type, body.lines)
    return {
        "accepted": result["accepted"],
        "duplicates": result["duplicates"],
        "errors": result["errors"],
        "detection": result["detection"],
    }


# ---------- overview ----------

@app.get("/api/overview")
def overview():
    now = datetime.now(timezone.utc)
    since = _iso(now - timedelta(hours=24))
    sev_rows = _query(
        "SELECT severity, COUNT(*) AS n FROM events WHERE timestamp >= ? GROUP BY severity",
        (since,))
    sev_counts = {s: 0 for s in SEVERITIES}
    sev_counts.update({r["severity"]: r["n"] for r in sev_rows})

    # Hourly stacked timeline for the last 24 hours (oldest first).
    hour_rows = _query(
        "SELECT substr(timestamp, 1, 13) AS hour, severity, COUNT(*) AS n "
        "FROM events WHERE timestamp >= ? GROUP BY hour, severity", (since,))
    # Per hour: all events, and failed logins + HTTP errors (status 400 and up).
    failed_rows = _query(
        "SELECT substr(timestamp, 1, 13) AS hour, COUNT(*) AS all_events, "
        "SUM(CASE WHEN event_type IN ('auth_failure', 'invalid_user') "
        "OR (source_type = 'web' AND CAST(json_extract(extra, '$.http_status') AS INTEGER) >= 400) "
        "THEN 1 ELSE 0 END) AS failed_or_errors "
        "FROM events WHERE timestamp >= ? GROUP BY hour", (since,))
    buckets = {}
    for i in range(24):
        hour = now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=23 - i)
        key = hour.strftime("%Y-%m-%dT%H")
        buckets[key] = {"hour": f"{hour:%H}:00", "date": key, "all": 0, "failed_or_errors": 0,
                        **{s: 0 for s in SEVERITIES}}
    for r in hour_rows:
        if r["hour"] in buckets and r["severity"] in SEVERITIES:
            buckets[r["hour"]][r["severity"]] = r["n"]
    for r in failed_rows:
        if r["hour"] in buckets:
            buckets[r["hour"]]["all"] = r["all_events"]
            buckets[r["hour"]]["failed_or_errors"] = r["failed_or_errors"] or 0

    # Alerts: open counts by severity, and worst-severity rollups for IPs and MITRE techniques.
    open_sev = {r["severity"]: r["n"] for r in _query(
        "SELECT severity, COUNT(*) AS n FROM alerts WHERE status != 'closed' GROUP BY severity")}
    alert_ip_rows = _query(
        "SELECT source_ip, severity FROM alerts WHERE source_ip IS NOT NULL AND source_ip != ''")
    ip_alerts, ip_severities = {}, {}
    for r in alert_ip_rows:
        ip_alerts[r["source_ip"]] = ip_alerts.get(r["source_ip"], 0) + 1
        ip_severities.setdefault(r["source_ip"], []).append(r["severity"])
    ext_by_ip = {}
    if ip_alerts:
        marks = ",".join("?" for _ in ip_alerts)
        ext_by_ip = {r["source_ip"]: r["ext"] for r in _query(
            f"SELECT source_ip, MAX(is_external_ip) AS ext FROM events "
            f"WHERE source_ip IN ({marks}) GROUP BY source_ip", list(ip_alerts))}
    top_ips = sorted(ip_alerts, key=lambda ip: (-ip_alerts[ip],
                     -SEVERITIES.index(_worst(ip_severities[ip]) or "info")))[:5]
    top_suspicious = [{
        "ip": ip,
        "is_external": bool(ext_by_ip.get(ip)),
        "alerts": ip_alerts[ip],
        "worst_severity": _worst(ip_severities[ip]),
    } for ip in top_ips]

    mitre_sev = {}
    for r in _query("SELECT mitre_id, severity FROM alerts "
                    "WHERE mitre_id IS NOT NULL AND mitre_id != ''"):
        mitre_sev.setdefault(r["mitre_id"], []).append(r["severity"])
    names = _mitre_names()
    mitre_grid = sorted(({
        "mitre_id": mid, "name": names.get(mid, ""), "alerts": len(sevs),
        "worst_severity": _worst(sevs),
    } for mid, sevs in mitre_sev.items()), key=lambda m: -m["alerts"])

    newest = _query("SELECT id, timestamp FROM events ORDER BY id DESC LIMIT 1")
    last_event = _scalar("SELECT MAX(timestamp) FROM events")
    return {
        "generated_at": _iso(now),
        "last_event_at": last_event,
        "kpis": {
            "events_stored": db.count_events(),
            "events_24h": _scalar("SELECT COUNT(*) FROM events WHERE timestamp >= ?", (since,)),
            "log_sources": _scalar("SELECT COUNT(DISTINCT source_type) FROM events"),
            "high_open": open_sev.get("high", 0),
            "failed_logins_24h": _scalar(
                "SELECT COUNT(*) FROM events WHERE timestamp >= ? "
                "AND event_type IN ('auth_failure', 'invalid_user')", (since,)),
            "external_ips_24h": _scalar(
                "SELECT COUNT(DISTINCT source_ip) FROM events WHERE timestamp >= ? "
                "AND is_external_ip = 1", (since,)),
            "open_alerts": _scalar("SELECT COUNT(*) FROM alerts WHERE status != 'closed'"),
            "critical_open": _scalar(
                "SELECT COUNT(*) FROM alerts WHERE severity = 'critical' AND status != 'closed'"),
        },
        "timeline_24h": list(buckets.values()),
        "severity_24h": [{"severity": s, "count": sev_counts[s]} for s in SEVERITIES],
        "open_alerts_by_severity": [{"severity": s, "count": open_sev.get(s, 0)}
                                    for s in SEVERITIES],
        "log_sources_24h": _query(
            "SELECT source_type AS source, COUNT(*) AS count FROM events "
            "WHERE timestamp >= ? GROUP BY source_type ORDER BY count DESC", (since,)),
        "latest_alerts": [_alert_out(r) for r in _query(
            "SELECT id, rule_id, rule_title, severity, status, source_ip, username, hostname, "
            "last_seen, event_count, mitre_id FROM alerts "
            "ORDER BY last_seen DESC, id DESC LIMIT 5")],
        "top_suspicious_ips": top_suspicious,
        "mitre_grid": mitre_grid,
        "newest_event": newest[0] if newest else None,
        "streaming": streamer.running(),
    }


# ---------- alerts ----------

class AlertPatch(BaseModel):
    status: Literal["open", "investigating", "closed"]


@app.get("/api/alerts")
def list_alerts(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    clauses, params = [], []
    if status:
        if status not in ALERT_STATUSES:
            raise HTTPException(400, "status must be open, investigating or closed")
        clauses.append("status = ?")
        params.append(status)
    if severity:
        if severity not in SEVERITIES:
            raise HTTPException(400, "unknown severity")
        clauses.append("severity = ?")
        params.append(severity)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    total = _scalar(f"SELECT COUNT(*) FROM alerts {where}", params)
    rows = _query(
        f"SELECT * FROM alerts {where} ORDER BY last_seen DESC, id DESC LIMIT ? OFFSET ?",
        params + [limit, offset])
    return {"items": [_alert_out(r) for r in rows], "total": total,
            "limit": limit, "offset": offset}


@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: int):
    rows = _query("SELECT * FROM alerts WHERE id = ?", (alert_id,))
    if not rows:
        raise HTTPException(404, "alert not found")
    alert = _alert_out(rows[0])
    rule = _rule_catalog().get(alert["rule_id"], {})
    alert["rule_description"] = rule.get("description") or ""
    alert["logic_summary"] = rule.get("logic_summary") or ""
    events = []
    if alert["event_ids"]:
        marks = ",".join("?" for _ in alert["event_ids"])
        events = [_event_out(r) for r in _query(
            f"SELECT * FROM events WHERE id IN ({marks}) ORDER BY timestamp, id",
            alert["event_ids"])]
    alert["events"] = events
    return alert


@app.patch("/api/alerts/{alert_id}")
def update_alert(alert_id: int, body: AlertPatch):
    if _execute("UPDATE alerts SET status = ? WHERE id = ?", (body.status, alert_id)) == 0:
        raise HTTPException(404, "alert not found")
    return get_alert(alert_id)


# ---------- events ----------

@app.get("/api/events")
def list_events(
    q: str = "",
    source: Optional[str] = None,
    from_: Optional[str] = Query(None, alias="from", description="ISO time, e.g. 2026-12-14T00:00:00Z"),
    to: Optional[str] = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    if source and source not in PARSERS:
        raise HTTPException(400, "unknown source")
    where, params = _event_where(q, source, from_, to)
    total = _scalar(f"SELECT COUNT(*) FROM events {where}", params)
    rows = _query(
        f"SELECT * FROM events {where} ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?",
        params + [limit, offset])
    return {"items": [_event_out(r) for r in rows], "total": total,
            "limit": limit, "offset": offset}


@app.get("/api/events/{event_id}")
def get_event(event_id: int):
    rows = _query("SELECT * FROM events WHERE id = ?", (event_id,))
    if not rows:
        raise HTTPException(404, "event not found")
    return _event_out(rows[0])


# ---------- rules ----------

class RulePatch(BaseModel):
    enabled: bool


@app.get("/api/rules")
def list_rules():
    state = db.get_rule_state()
    counts = {r["rule_id"]: r["n"] for r in _query(
        "SELECT rule_id, COUNT(*) AS n FROM alerts GROUP BY rule_id")}
    objects = _rule_objects()
    return {"items": [_rule_out(r, state, counts, objects) for r in _load_rules_yaml()]}


@app.patch("/api/rules/{rule_id}")
def update_rule(rule_id: str, body: RulePatch):
    rule = _find_rule(rule_id)
    if rule is None:
        raise HTTPException(404, "rule not found")
    db.set_rule_state(rule_id, body.enabled)
    run_detection_safely()  # so the change shows up in alerts right away
    counts = {r["rule_id"]: r["n"] for r in _query(
        "SELECT rule_id, COUNT(*) AS n FROM alerts GROUP BY rule_id")}
    return _rule_out(rule, db.get_rule_state(), counts, _rule_objects())


# ---------- simulator and status ----------

class StreamBody(BaseModel):
    enabled: bool = True


@app.post("/api/simulator/stream")
def simulator_stream(body: StreamBody):
    if body.enabled:
        streamer.start()
    else:
        streamer.stop()
    return {"streaming": streamer.running(), "live_events_sent": streamer.sent}


@app.post("/api/simulator/start")
def simulator_start():
    streamer.start()
    return {"streaming": streamer.running(), "live_events_sent": streamer.sent}


@app.post("/api/simulator/stop")
def simulator_stop():
    streamer.stop()
    return {"streaming": streamer.running(), "live_events_sent": streamer.sent}


@app.get("/api/simulator/status")
def simulator_status():
    return {"streaming": streamer.running(), "live_events_sent": streamer.sent}


@app.get("/api/status")
def status():
    return {
        "tailer": {"running": tail.running(), "lines_ingested": tail.lines_ingested,
                   "inbox": str(tailer.INBOX), "last_poll_at": tail.last_poll_at},
        "winlog": winlog_reader.status() if WINLOG_ENABLED else {
            "enabled": False, "supported": winlog.supported(), "running": False},
        "ok": True,
        "read_only": READ_ONLY,
        "events": db.count_events(),
        "alerts": _scalar("SELECT COUNT(*) FROM alerts"),
        "rules_loaded": len(_load_rules_yaml()),
        "streaming": streamer.running(),
        "live_events_sent": streamer.sent,
        "seeded_at": db.get_meta("seeded_at"),
        "ingest_formats": sorted(PARSERS),
    }


@app.get("/api/threat-intel")
def threat_intel_status():
    return threat_intel.status()


@app.get("/api/threat-intel/lookup")
def threat_intel_lookup(ip: str = Query(..., max_length=64)):
    try:
        return threat_intel.lookup(ip)
    except ValueError:
        raise HTTPException(400, "ip must be an IPv4 or IPv6 address")


LIVE_LIMIT = 100          # most new events or alerts returned per call
LIVE_START_EVENTS = 30    # first call (no cursor): latest events
LIVE_START_ALERTS = 5     # first call (no cursor): latest alerts


def _utc_ms_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _parse_ms(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00")) if text else None


@app.get("/api/live")
def live(after_id: Optional[int] = Query(None, ge=0),
         after_alert_id: Optional[int] = Query(None, ge=0)):
    """Poll for what is new. Pass the last_id and last_alert_id from the previous reply.

    Each new alert has detect_latency_s: seconds from the newest evidence event being stored
    to the alert being raised. Null when the timing is not known (rows stored before timing existed).
    """
    if after_id is None:
        events = list(reversed(_query(
            "SELECT * FROM events ORDER BY id DESC LIMIT ?", (LIVE_START_EVENTS,))))
    else:
        events = _query("SELECT * FROM events WHERE id > ? ORDER BY id ASC LIMIT ?",
                        (after_id, LIVE_LIMIT))
    if after_alert_id is None:
        alert_rows = list(reversed(_query(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (LIVE_START_ALERTS,))))
    else:
        alert_rows = _query("SELECT * FROM alerts WHERE id > ? ORDER BY id ASC LIMIT ?",
                            (after_alert_id, LIVE_LIMIT))

    # Continue from the last row returned, so a burst larger than LIVE_LIMIT is never skipped.
    if events:
        last_id = events[-1]["id"]
    elif after_id is not None:
        last_id = after_id
    else:
        last_id = _scalar("SELECT COALESCE(MAX(id), 0) FROM events")
    if alert_rows:
        last_alert_id = alert_rows[-1]["id"]
    elif after_alert_id is not None:
        last_alert_id = after_alert_id
    else:
        last_alert_id = _scalar("SELECT COALESCE(MAX(id), 0) FROM alerts")

    alerts = []
    for row in alert_rows:
        out = _alert_out(row)
        out["detect_latency_s"] = None
        ids = out["event_ids"]
        raised_text = row.get("created_at")
        if ids and raised_text:
            # Newest evidence event stored at or before the alert was raised. An upsert keeps
            # created_at but can add later evidence, so a later event must not count.
            marks = ",".join("?" for _ in ids)
            newest = _query(
                f"SELECT ingested_at FROM events WHERE id IN ({marks}) "
                "AND ingested_at IS NOT NULL AND ingested_at <= ? "
                "ORDER BY ingested_at DESC LIMIT 1",
                (*ids, raised_text))
            if newest:
                ingested = _parse_ms(newest[0]["ingested_at"])
                raised = _parse_ms(raised_text)
                latency = round((raised - ingested).total_seconds(), 3)
                if latency >= 0:
                    out["detect_latency_s"] = latency
        alerts.append(out)

    cutoff = (datetime.now(timezone.utc) - timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    return {
        "events": [_event_out(r) for r in events],
        "alerts": alerts,
        "last_id": last_id,
        "last_alert_id": last_alert_id,
        "server_time": _utc_ms_now(),
        "events_last_minute": _scalar(
            "SELECT COUNT(*) FROM events WHERE ingested_at >= ?", (cutoff,)),
    }


# Serve the built React app when it exists (npm run build). Must stay last.
if FRONTEND_DIST.exists():
    app.mount("/", StaticFiles(directory=FRONTEND_DIST, html=True), name="frontend")
