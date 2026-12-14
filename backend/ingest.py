"""Ingest raw log lines: parse, store (deduplicated), then run detection."""
import importlib
import logging

import db
import threat_intel
from normalize import PARSERS, ParseError

log = logging.getLogger("siem.ingest")


def _run_engine():
    try:
        engine = importlib.import_module("detection.engine")
    except ModuleNotFoundError:
        return "not available"
    try:
        touched = engine.run_detection(str(db.DB_PATH))
        return f"{touched} alerts updated"
    except Exception as exc:  # detection must never stop ingestion
        log.exception("detection failed")
        return f"failed: {exc}"


def run_detection_safely():
    """Run the rule engine, then threat-intel matching. Returns a short status string."""
    status = _run_engine()
    try:
        threat_intel.match_indicators()
    except Exception:  # a bad feed must never stop ingestion
        log.exception("threat intel matching failed")
    return status


def ingest_lines(source_type, lines, default_host=None, run_detect=True):
    if source_type not in PARSERS:
        raise ValueError("source_type must be one of: web, linux_auth, windows")
    parser = PARSERS[source_type]
    accepted = duplicates = 0
    errors = []
    kwargs = {"default_host": default_host} if default_host else {}
    with db._lock:
        conn = db.connect()
        try:
            for i, line in enumerate(lines):
                line = (line or "").rstrip("\r\n")
                if not line.strip():
                    continue
                try:
                    ev = parser(line, **kwargs)
                except ParseError as exc:
                    errors.append({"line": i, "reason": str(exc)})
                    continue
                if db.insert_event(conn, ev):
                    accepted += 1
                else:
                    duplicates += 1
            conn.commit()
        finally:
            conn.close()
    detection = run_detection_safely() if (run_detect and accepted) else "skipped"
    return {"accepted": accepted, "duplicates": duplicates, "errors": errors,
            "detection": detection}
