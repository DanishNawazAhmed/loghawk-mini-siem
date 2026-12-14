"""Checks for the live feed (/api/live), detection timing, the threat-intel lookup, and the
Windows parser fixes reported by Rex (1102 UserData, 4688 NewProcessName, "-" fields).

Run from the backend folder:
    python -m unittest discover -s tests -v
Uses its own temporary databases.
"""
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))

TMP_DIR = tempfile.mkdtemp(prefix="siem-live-test-")
# Set before `import db`: db binds its path at import time. This file runs first in
# discovery order, so without this line the suite would reset the real backend/siem.db.
os.environ["SIEM_DB"] = str(Path(TMP_DIR) / "import.db")
os.environ["SIEM_SEED"] = "0"

import db  # noqa: E402
import threat_intel  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from ingest import ingest_lines  # noqa: E402
from normalize import parse_windows  # noqa: E402

NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def fresh_db_path():
    """Each test gets its own empty database, so rows never leak between tests."""
    return Path(tempfile.mkdtemp(dir=TMP_DIR)) / "siem.db"


def linux_fail(n, user="dana", ip="203.0.113.66", second=None):
    sec = n if second is None else second
    return f"Dec 14 10:00:{sec:02d} web01 sshd[{100 + n}]: Failed password for {user} from {ip} port 22 ssh2"


class ParserFixTests(unittest.TestCase):
    def test_1102_fields_are_read_from_userdata(self):
        xml = (f'<Event xmlns="{NS}"><System><EventID>1102</EventID>'
               '<TimeCreated SystemTime="2026-12-14T10:00:00.1234567Z"/>'
               '<EventRecordID>7</EventRecordID><Computer>WS-FIN-07</Computer></System>'
               '<UserData><LogFileCleared><SubjectUserName>alice</SubjectUserName>'
               '<SubjectDomainName>WS-FIN-07</SubjectDomainName></LogFileCleared></UserData></Event>')
        ev = parse_windows(xml)
        self.assertEqual(ev["event_type"], "log_cleared")
        self.assertEqual(ev["username"], "alice")
        self.assertEqual(ev["extra"]["actor"], "alice")

    def test_4688_uses_new_process_name(self):
        line = json.dumps({"EventID": 4688, "TimeCreated": "2026-12-14T10:00:00Z",
                           "NewProcessName": "C:\\Windows\\System32\\cmd.exe",
                           "SubjectUserName": "bob", "TargetUserName": "-",
                           "CommandLine": "cmd /c whoami"})
        ev = parse_windows(line)
        self.assertEqual(ev["process"], "C:\\Windows\\System32\\cmd.exe")
        self.assertEqual(ev["username"], "bob")  # "-" target falls back to the subject
        self.assertNotEqual(ev["username"], "-")

    def test_dash_placeholders_are_not_usernames(self):
        line = json.dumps({"EventID": 4625, "TimeCreated": "2026-12-14T10:00:00Z",
                           "SubjectUserName": "-", "TargetUserName": "-", "IpAddress": "-"})
        ev = parse_windows(line)
        self.assertIsNone(ev["username"])
        self.assertIsNone(ev["source_ip"])


class TimingAndMigrationTests(unittest.TestCase):
    def setUp(self):
        self.previous_path = db.DB_PATH

    def tearDown(self):
        db.set_db_path(self.previous_path)

    def test_old_database_gets_new_columns_and_triggers(self):
        path = Path(TMP_DIR) / "old.db"
        if path.exists():
            path.unlink()
        conn = sqlite3.connect(str(path))
        conn.executescript("""
            CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
              source_type TEXT NOT NULL, event_type TEXT NOT NULL, severity TEXT NOT NULL,
              source_ip TEXT, is_external_ip INTEGER NOT NULL DEFAULT 0, username TEXT,
              hostname TEXT, message TEXT NOT NULL, raw_log TEXT NOT NULL, process TEXT,
              command_line TEXT, event_code TEXT, extra TEXT NOT NULL DEFAULT '{}',
              fingerprint TEXT NOT NULL UNIQUE);
            CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id TEXT NOT NULL,
              rule_title TEXT NOT NULL, severity TEXT NOT NULL, mitre_id TEXT,
              status TEXT NOT NULL DEFAULT 'open', source_ip TEXT, username TEXT, hostname TEXT,
              first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, event_count INTEGER NOT NULL DEFAULT 0,
              summary TEXT NOT NULL DEFAULT '', event_ids TEXT NOT NULL DEFAULT '[]',
              dedupe_key TEXT NOT NULL UNIQUE);
            INSERT INTO alerts (rule_id, rule_title, severity, first_seen, last_seen, dedupe_key)
              VALUES ('LH-001', 'old', 'high', '2026-12-14T10:00:00Z', '2026-12-14T10:00:00Z', 'old-1');
        """)
        conn.commit()
        conn.close()
        db.set_db_path(path)
        db.init_db()  # must not fail on the old layout
        conn = db.connect()
        try:
            cols_e = {r["name"] for r in conn.execute("PRAGMA table_info(events)")}
            cols_a = {r["name"] for r in conn.execute("PRAGMA table_info(alerts)")}
            self.assertIn("ingested_at", cols_e)
            self.assertIn("created_at", cols_a)
            # the rule engine writes alerts with its own INSERT; the trigger must still stamp created_at
            conn.execute("INSERT INTO alerts (rule_id, rule_title, severity, first_seen, last_seen, dedupe_key) "
                         "VALUES ('LH-002', 'new', 'low', '2026-12-14T10:00:00Z', '2026-12-14T10:00:00Z', 'new-1')")
            conn.commit()
            created = conn.execute("SELECT created_at FROM alerts WHERE dedupe_key='new-1'").fetchone()[0]
            self.assertRegex(created, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
        finally:
            conn.close()

    def test_events_get_ingested_at_in_milliseconds(self):
        db.set_db_path(fresh_db_path())
        db.init_db()
        ingest_lines("linux_auth", [linux_fail(1)], run_detect=False)
        conn = db.connect()
        try:
            value = conn.execute("SELECT ingested_at FROM events").fetchone()[0]
        finally:
            conn.close()
        self.assertRegex(value, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")

    def test_detection_latency_is_reported_for_new_alert(self):
        db.set_db_path(fresh_db_path())
        db.init_db()
        ingest_lines("linux_auth", [linux_fail(i, user="erin", ip="198.51.100.200", second=i)
                                    for i in range(5)], run_detect=True)
        client = TestClient(_app())
        reply = client.get("/api/live?after_alert_id=0").json()
        lh001 = [a for a in reply["alerts"] if a["rule_id"] == "LH-001" and a["username"] == "erin"]
        self.assertTrue(lh001, "LH-001 alert should be in the live reply")
        latency = lh001[0]["detect_latency_s"]
        self.assertIsNotNone(latency)
        self.assertGreaterEqual(latency, 0)
        self.assertLess(latency, 60)


def _app():
    import main  # noqa: E402
    return main.app


class UpsertLatencyTests(unittest.TestCase):
    """An alert keeps its created_at when later evidence is merged into it. Latency must never
    be negative, and must come from evidence that was stored before the alert was raised."""

    def setUp(self):
        self.previous_path = db.DB_PATH
        db.set_db_path(fresh_db_path())
        db.init_db()
        self.client = TestClient(_app())

    def tearDown(self):
        db.set_db_path(self.previous_path)

    def _alert_with_evidence(self, created_at):
        ingest_lines("linux_auth", [linux_fail(i, user="up", ip="198.51.100.31", second=i)
                                    for i in range(3)], run_detect=False)
        conn = db.connect()
        try:
            ids = [r[0] for r in conn.execute("SELECT id FROM events ORDER BY id")]
            stamps = ["2026-12-14T10:00:00.000Z", "2026-12-14T10:00:05.000Z", "2026-12-14T10:05:00.000Z"]
            for event_id, stamp in zip(ids, stamps):
                conn.execute("UPDATE events SET ingested_at = ? WHERE id = ?", (stamp, event_id))
            conn.execute(
                "INSERT INTO alerts (rule_id, rule_title, severity, first_seen, last_seen, dedupe_key, "
                "event_ids, created_at, source_ip, username) VALUES ('LH-001', 'test', 'high', ?, ?, "
                "'up-test', ?, ?, '198.51.100.31', 'up')",
                (created_at, created_at, json.dumps(ids), created_at))
            conn.commit()
        finally:
            conn.close()

    def _latency(self):
        reply = self.client.get("/api/live?after_alert_id=0").json()
        alerts = [a for a in reply["alerts"] if a["dedupe_key"] == "up-test"]
        self.assertEqual(len(alerts), 1)
        return alerts[0]["detect_latency_s"]

    def test_upserted_alert_uses_evidence_stored_before_it_was_raised(self):
        # Raised at 10:00:07; a later event (10:05:00) was merged in afterwards.
        self._alert_with_evidence("2026-12-14T10:00:07.000Z")
        self.assertEqual(self._latency(), 2.0)  # from the 10:00:05 event, not the 10:05 one

    def test_latency_is_null_when_no_evidence_existed_before_the_alert(self):
        self._alert_with_evidence("2026-12-14T09:59:00.000Z")
        self.assertIsNone(self._latency())


class LiveCursorTests(unittest.TestCase):
    def setUp(self):
        self.previous_path = db.DB_PATH
        db.set_db_path(fresh_db_path())
        db.init_db()
        self.client = TestClient(_app())

    def tearDown(self):
        db.set_db_path(self.previous_path)

    def test_first_call_returns_latest_30_oldest_first(self):
        ingest_lines("linux_auth", [linux_fail(i, user=f"u{i}", ip="198.51.100.9", second=i % 60)
                                    for i in range(35)], run_detect=False)
        reply = self.client.get("/api/live").json()
        ids = [e["id"] for e in reply["events"]]
        self.assertEqual(len(ids), 30)
        self.assertEqual(ids, sorted(ids))
        self.assertEqual(reply["last_id"], ids[-1])
        self.assertIn("server_time", reply)
        self.assertIsInstance(reply["events_last_minute"], int)

    def test_cursor_returns_only_new_rows_and_never_skips_a_burst(self):
        ingest_lines("linux_auth", [linux_fail(i, user="a", ip="198.51.100.9", second=i % 60)
                                    for i in range(5)], run_detect=False)
        first = self.client.get("/api/live").json()
        cursor = first["last_id"]
        empty = self.client.get(f"/api/live?after_id={cursor}").json()
        self.assertEqual(empty["events"], [])
        self.assertEqual(empty["last_id"], cursor)

        ingest_lines("linux_auth", [f"Dec 14 11:00:{i % 60:02d} web01 sshd[{900 + i}]: "
                                    f"Failed password for b from 198.51.100.9 port {i} ssh2"
                                    for i in range(120)], run_detect=False)
        page1 = self.client.get(f"/api/live?after_id={cursor}").json()
        self.assertEqual(len(page1["events"]), 100)
        page2 = self.client.get(f"/api/live?after_id={page1['last_id']}").json()
        self.assertEqual(len(page2["events"]), 20)
        seen = [e["id"] for e in page1["events"] + page2["events"]]
        self.assertEqual(seen, sorted(seen))
        self.assertEqual(len(set(seen)), 120)

    def test_alert_cursor_defaults_to_latest_five(self):
        ingest_lines("linux_auth", [linux_fail(i, user="zed", ip="198.51.100.9", second=i)
                                    for i in range(5)], run_detect=True)
        reply = self.client.get("/api/live").json()
        self.assertLessEqual(len(reply["alerts"]), 5)
        self.assertGreaterEqual(reply["last_alert_id"], 1)


class ThreatIntelLookupTests(unittest.TestCase):
    def setUp(self):
        self.previous_path = db.DB_PATH
        db.set_db_path(fresh_db_path())
        db.init_db()
        self.feed = Path(TMP_DIR) / "lookup.csv"
        self.feed.write_text("indicator,label,severity\n192.0.2.0/24,Test range,medium\n"
                             "192.0.2.9,Single host,critical\n", encoding="utf-8")

    def tearDown(self):
        db.set_db_path(self.previous_path)

    def test_lookup_reports_every_matching_indicator(self):
        result = threat_intel.lookup("192.0.2.9", self.feed)
        self.assertTrue(result["matched"])
        self.assertEqual(len(result["matches"]), 2)
        self.assertIsNone(result["alert"])
        self.assertFalse(threat_intel.lookup("198.51.100.1", self.feed)["matched"])

    def test_endpoint_rejects_non_ip_text(self):
        client = TestClient(_app())
        self.assertEqual(client.get("/api/threat-intel/lookup?ip=not-an-ip").status_code, 400)
        self.assertEqual(client.get("/api/threat-intel/lookup").status_code, 422)


if __name__ == "__main__":
    unittest.main()
