"""LH-004 (login outside working hours) must use the machine's LOCAL hour.

Events are stored with UTC timestamps ("...Z"). The detection engine converts them to
local time before the `hour` check, so a 02:30 local login fires even when its UTC
hour is in the daytime (for example 21:00 UTC in India), and a 14:30 local login
does not fire even if its UTC hour is before 06:00.

Run from the backend folder:
    python -m unittest discover -s tests -v
"""
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from detection.engine import evaluate, get_rules, parse_ts  # noqa: E402
from detection.rules import get_field  # noqa: E402


def utc_stamp_for_local(local_naive: datetime) -> str:
    """The stored UTC string for a wall-clock time on this machine."""
    return local_naive.astimezone().astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def login(event_id: int, local_naive: datetime) -> dict:
    stamp = utc_stamp_for_local(local_naive)
    return {
        "id": event_id, "timestamp": stamp, "ts": parse_ts(stamp),
        "source": "linux_auth", "event_type": "auth_success", "severity": "info",
        "username": "j.smith", "hostname": "web01",
        "source_ip": "203.0.113.66", "is_external_ip": 1,
        "message": "Accepted password for j.smith", "extra": {},
    }


class LocalHourTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rule = next(r for r in get_rules() if r.id == "LH-004")

    def test_parse_ts_converts_utc_to_local(self):
        local = datetime(2026, 12, 14, 2, 30)
        ts = parse_ts(utc_stamp_for_local(local))
        self.assertEqual((ts.hour, ts.minute), (2, 30))
        self.assertEqual(get_field({"ts": ts}, "hour"), 2)

    def test_night_login_local_time_fires(self):
        ev = login(1, datetime(2026, 12, 14, 2, 30))
        self.assertTrue(self.rule.match(ev))
        self.assertEqual(len(evaluate(self.rule, [ev])), 1)

    def test_afternoon_login_local_time_is_quiet(self):
        ev = login(2, datetime(2026, 12, 14, 14, 30))
        self.assertFalse(self.rule.match(ev))
        self.assertEqual(evaluate(self.rule, [ev]), [])

    def test_utc_hour_is_not_used(self):
        """Only meaningful when this machine is not on UTC (it is IST, +05:30, here)."""
        offset = datetime(2026, 12, 14, 12, 0).astimezone().utcoffset()
        if not offset:
            self.skipTest("machine clock is UTC; local and UTC hours are the same")
        night = login(3, datetime(2026, 12, 14, 2, 30))
        utc_hour = int(night["timestamp"][11:13])
        if utc_hour >= 6:  # e.g. 21:00 UTC: a UTC-based check would miss this login
            self.assertTrue(self.rule.match(night))


if __name__ == "__main__":
    unittest.main()
