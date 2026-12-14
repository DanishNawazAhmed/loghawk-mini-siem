"""Local threat-intelligence matching.

Reads a CSV feed of indicators (IPs or CIDR ranges) and raises a TI-001 alert for every
stored event whose source IP is on the list. Everything is local: no internet lookups and
no API key. The feed is plain text you can edit.

Feed format (threat_intel/indicators.csv):
    indicator,label,severity
    203.0.113.66,Known C2 server (demo),critical
    198.51.100.0/24,Scanning network (demo),high

Lines starting with # are comments. severity is one of low, medium, high, critical
(default high).
"""
import csv
import ipaddress
import logging
from pathlib import Path

import db

BASE_DIR = Path(__file__).resolve().parent.parent
FEED_PATH = BASE_DIR / "threat_intel" / "indicators.csv"
RULE_ID = "TI-001"
RULE_TITLE = "Activity from a listed threat indicator"
SEVERITIES = ("low", "medium", "high", "critical")
MAX_EVENT_IDS = 200
log = logging.getLogger("siem.threat_intel")


def load_feed(path=FEED_PATH):
    """Returns a list of (network, label, severity). Bad rows are skipped and logged."""
    path = Path(path)
    if not path.exists():
        return []
    entries = []
    with path.open(newline="", encoding="utf-8") as fh:
        lines = (line for line in fh if line.strip() and not line.lstrip().startswith("#"))
        for row in csv.DictReader(lines):
            raw = (row.get("indicator") or "").strip()
            if not raw:
                continue
            try:
                network = ipaddress.ip_network(raw, strict=False)
            except ValueError:
                log.warning("threat intel: skipped bad indicator %r", raw)
                continue
            label = (row.get("label") or "").strip() or raw
            severity = (row.get("severity") or "").strip().lower()
            if severity not in SEVERITIES:
                severity = "high"
            entries.append((network, label, severity))
    return entries


def _seen_ips():
    """Distinct source IPs in the events table with their counts and time range."""
    with db._lock:
        conn = db.connect()
        try:
            rows = conn.execute(
                "SELECT source_ip, COUNT(*) AS n, MIN(timestamp) AS first, MAX(timestamp) AS last "
                "FROM events WHERE source_ip IS NOT NULL AND source_ip != '' "
                "GROUP BY source_ip"
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


def _event_ids_for(ip):
    with db._lock:
        conn = db.connect()
        try:
            rows = conn.execute(
                "SELECT id FROM events WHERE source_ip = ? ORDER BY id DESC LIMIT ?",
                (ip, MAX_EVENT_IDS),
            ).fetchall()
            return sorted(r["id"] for r in rows)
        finally:
            conn.close()


def match_indicators(path=FEED_PATH):
    """Match the feed against stored events. Returns the number of TI-001 alerts written.

    Re-running is safe: alerts are keyed by indicator IP, so a second run refreshes
    the same alert instead of adding a new one.
    """
    feed = load_feed(path)
    if not feed:
        return 0
    seen = _seen_ips()
    written = 0
    for entry in seen:
        ip_text = entry["source_ip"]
        try:
            ip = ipaddress.ip_address(ip_text)
        except ValueError:
            continue
        hit = None
        for network, label, severity in feed:
            if ip.version == network.version and ip in network:
                if hit is None or SEVERITIES.index(severity) > SEVERITIES.index(hit[2]):
                    hit = (network, label, severity)
        if hit is None:
            continue
        network, label, severity = hit
        indicator = str(network) if network.num_addresses > 1 else str(network.network_address)
        event_ids = _event_ids_for(ip_text)
        db.upsert_alert({
            "rule_id": RULE_ID,
            "rule_title": RULE_TITLE,
            "severity": severity,
            "mitre_id": None,
            "mitre_name": None,
            "description": "Source IP matches the local threat indicator list (threat_intel/indicators.csv).",
            "status": "open",
            "source_ip": ip_text,
            "username": None,
            "hostname": None,
            "first_seen": entry["first"],
            "last_seen": entry["last"],
            "event_count": entry["n"],
            "summary": f"{entry['n']} event(s) from {ip_text} match indicator {indicator} ({label}).",
            "event_ids": event_ids,
            "dedupe_key": f"{RULE_ID}|{ip_text}",
        })
        written += 1
    return written


def _indicator_text(network):
    return str(network) if network.num_addresses > 1 else str(network.network_address)


def lookup(ip_text, path=FEED_PATH):
    """Check one IP against the feed. Raises ValueError for text that is not an IP address."""
    ip = ipaddress.ip_address(str(ip_text).strip())
    matches = [
        {"indicator": _indicator_text(network), "label": label, "severity": severity}
        for network, label, severity in load_feed(path)
        if ip.version == network.version and ip in network
    ]
    alert = db.get_alert_by_dedupe_key(f"{RULE_ID}|{ip}")
    return {
        "ip": str(ip),
        "matched": bool(matches),
        "matches": matches,
        "alert": ({"id": alert["id"], "severity": alert["severity"], "status": alert["status"]}
                  if alert else None),
    }


def status(path=FEED_PATH):
    """Feed info and the TI-001 alerts currently in the database, for the API."""
    feed = load_feed(path)
    with db._lock:
        conn = db.connect()
        try:
            alerts = [dict(r) for r in conn.execute(
                "SELECT id, source_ip, severity, event_count, last_seen FROM alerts "
                "WHERE rule_id = ? ORDER BY id", (RULE_ID,)
            ).fetchall()]
        finally:
            conn.close()
    return {
        "feed": str(Path(path).name),
        "feed_present": Path(path).exists(),
        "indicators": [
            {"indicator": str(n) if n.num_addresses > 1 else str(n.network_address),
             "label": label, "severity": severity}
            for n, label, severity in feed
        ],
        "matched_alerts": alerts,
    }
