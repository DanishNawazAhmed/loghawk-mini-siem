"""Checks for the Windows event log reader, threat-intel matching and the monitoring status.

Run from the backend folder:
    python -m unittest discover -s tests -v
Uses its own temporary database. wevtutil is stubbed, so these tests run on any OS.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))

TMP_DIR = tempfile.mkdtemp(prefix="siem-winlog-test-")
os.environ.setdefault("SIEM_DB", str(Path(TMP_DIR) / "test.db"))
os.environ["SIEM_SEED"] = "0"

import db  # noqa: E402
import threat_intel  # noqa: E402
import winlog  # noqa: E402
from ingest import ingest_lines  # noqa: E402
from normalize import parse_windows  # noqa: E402

NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def event_xml(record_id, event_id, data, computer="WS-FIN-07"):
    """One <Event> element like wevtutil /f:xml prints it (note the multi-line script body)."""
    body = "".join(f'<Data Name="{name}">{value}</Data>' for name, value in data)
    return (
        f'<Event xmlns="{NS}"><System><Provider Name="Test"/>'
        f"<EventID>{event_id}</EventID><Level>4</Level>"
        f'<TimeCreated SystemTime="2026-12-14T10:00:0{record_id % 10}.1234567Z"/>'
        f"<EventRecordID>{record_id}</EventRecordID>"
        f"<Computer>{computer}</Computer></System>"
        f"<EventData>{body}</EventData></Event>"
    )


FIXTURE_SCRIPT = "Get-Process\n  | Where-Object { $_.CPU -gt 1 }\nIEX (New-Object Net.WebClient)"
FIXTURE_OUTPUT = "\n".join([
    event_xml(101, 4625, [("TargetUserName", "bob"), ("IpAddress", "203.0.113.66")]),
    event_xml(102, 4104, [("ScriptBlockText", FIXTURE_SCRIPT)]),
])


class WinlogParsingTests(unittest.TestCase):
    def test_split_events_gives_one_line_per_event(self):
        events = winlog.split_events(FIXTURE_OUTPUT)
        self.assertEqual(len(events), 2)
        for ev in events:
            self.assertNotIn("\n", ev)
        self.assertEqual([winlog.record_id(e) for e in events], [101, 102])

    def test_split_events_handles_empty_output(self):
        self.assertEqual(winlog.split_events(""), [])
        self.assertEqual(winlog.split_events(None), [])

    def test_query_filters_ids_and_record_position(self):
        first = winlog.build_query((4624, 4625))
        self.assertEqual(first, "*[System[(EventID=4624 or EventID=4625)]]")
        later = winlog.build_query((4104,), after=500)
        self.assertEqual(later, "*[System[(EventID=4104) and EventRecordID>500]]")

    def test_multiline_script_block_becomes_powershell_event(self):
        events = winlog.split_events(FIXTURE_OUTPUT)
        ev = parse_windows(events[1])
        self.assertEqual(ev["event_type"], "powershell_script")
        self.assertIn("IEX (New-Object Net.WebClient)", ev["command_line"])
        self.assertEqual(ev["hostname"], "WS-FIN-07")


class WinlogCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.previous_path = db.DB_PATH
        db.set_db_path(Path(TMP_DIR) / "winlog.db")
        db.init_db()

    def tearDown(self):
        db.set_db_path(self.previous_path)

    def test_checkpoint_moves_forward_and_is_used_next_time(self):
        calls = []
        responses = [FIXTURE_OUTPUT, event_xml(103, 4625, [("TargetUserName", "carol"),
                                                            ("IpAddress", "203.0.113.66")])]

        def fake_wevtutil(args):
            calls.append(args)
            return responses.pop(0)

        original = winlog._run_wevtutil
        winlog._run_wevtutil = fake_wevtutil
        try:
            reader = winlog.WinLogReader(channels={"Security": (4625,)})
            first = reader.poll_once()
            self.assertEqual(db.get_meta("winlog:Security"), "102")
            self.assertIn("/rd:true", calls[0])          # first run: newest events
            second = reader.poll_once()
            self.assertIn("/rd:false", calls[1])         # later runs: oldest unread first
            self.assertIn("EventRecordID>102", calls[1][2])
            self.assertEqual(db.get_meta("winlog:Security"), "103")
        finally:
            winlog._run_wevtutil = original
        self.assertEqual(first, 2)
        self.assertEqual(second, 1)

    def test_access_denied_is_reported_per_channel(self):
        def denied(args):
            raise winlog.WinLogError("access denied: start LogHawk as Administrator to read this log")

        original = winlog._run_wevtutil
        winlog._run_wevtutil = denied
        try:
            reader = winlog.WinLogReader(channels={"Security": (4625,)})
            reader.poll_once()
            status = reader.status()
        finally:
            winlog._run_wevtutil = original
        self.assertIn("Administrator", status["channels"]["Security"]["error"])


class ThreatIntelTests(unittest.TestCase):
    def setUp(self):
        self.previous_path = db.DB_PATH
        db.set_db_path(Path(TMP_DIR) / "ti.db")
        db.init_db()
        self.feed = Path(TMP_DIR) / "indicators.csv"
        self.feed.write_text(
            "# comment line\n"
            "indicator,label,severity\n"
            "203.0.113.66,Test C2,critical\n"
            "198.51.100.0/24,Test scanner,medium\n"
            "not-an-address,Broken row,high\n"
            "192.0.2.5,Odd severity,extreme\n",
            encoding="utf-8")
        ingest_lines("linux_auth", [
            "Dec 14 10:00:00 web01 sshd[1]: Failed password for bob from 203.0.113.66 port 22 ssh2",
            "Dec 14 10:00:01 web01 sshd[2]: Failed password for bob from 198.51.100.9 port 22 ssh2",
            "Dec 14 10:00:02 web01 sshd[3]: Failed password for bob from 192.0.2.5 port 22 ssh2",
            "Dec 14 10:00:03 web01 sshd[4]: Failed password for bob from 10.0.0.8 port 22 ssh2",
        ], run_detect=False)

    def tearDown(self):
        db.set_db_path(self.previous_path)

    def test_feed_loading_skips_bad_rows_and_defaults_severity(self):
        entries = threat_intel.load_feed(self.feed)
        labels = [label for _, label, _ in entries]
        self.assertEqual(labels, ["Test C2", "Test scanner", "Odd severity"])
        self.assertEqual(entries[2][2], "high")  # "extreme" is not a severity, so it defaults

    def test_ip_and_cidr_match_create_ti_alerts(self):
        written = threat_intel.match_indicators(self.feed)
        self.assertEqual(written, 3)
        c2 = db.get_alert_by_dedupe_key("TI-001|203.0.113.66")
        self.assertEqual(c2["rule_id"], "TI-001")
        self.assertEqual(c2["severity"], "critical")
        self.assertEqual(c2["event_count"], 1)
        self.assertIn("203.0.113.66", c2["summary"])
        scanner = db.get_alert_by_dedupe_key("TI-001|198.51.100.9")
        self.assertEqual(scanner["severity"], "medium")
        self.assertIsNone(db.get_alert_by_dedupe_key("TI-001|10.0.0.8"))

    def test_rerun_is_idempotent_and_keeps_status(self):
        threat_intel.match_indicators(self.feed)
        first = db.get_alert_by_dedupe_key("TI-001|203.0.113.66")
        conn = db.connect()
        try:
            conn.execute("UPDATE alerts SET status = 'investigating' WHERE id = ?", (first["id"],))
            conn.commit()
        finally:
            conn.close()
        threat_intel.match_indicators(self.feed)
        again = db.get_alert_by_dedupe_key("TI-001|203.0.113.66")
        self.assertEqual(again["id"], first["id"])
        self.assertEqual(again["status"], "investigating")
        conn = db.connect()
        try:
            count = conn.execute("SELECT COUNT(*) FROM alerts WHERE rule_id = 'TI-001'").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(count, 3)

    def test_missing_feed_is_a_no_op(self):
        self.assertEqual(threat_intel.match_indicators(Path(TMP_DIR) / "missing.csv"), 0)

    def test_status_shape(self):
        threat_intel.match_indicators(self.feed)
        status = threat_intel.status(self.feed)
        self.assertTrue(status["feed_present"])
        self.assertEqual(len(status["indicators"]), 3)
        self.assertEqual(len(status["matched_alerts"]), 3)
        self.assertEqual({"indicator", "label", "severity"}, set(status["indicators"][0]))


if __name__ == "__main__":
    unittest.main()
