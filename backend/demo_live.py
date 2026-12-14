"""Demonstrates real-time log monitoring: writes live log lines, times how long LogHawk takes to show them.

Run this while the server is running (start.bat or start.sh), from the backend folder:

    python demo_live.py

What it does:
1. Checks that the server answers and that the inbox tailer is running.
2. Appends 8 failed SSH logins (one every 1.5 s) to a new file in sample_logs/inbox/linux_auth/.
   The tailer picks them up on its own. Nothing is sent through the API.
3. Polls the event search until each line is visible and measures the delay.
4. Waits for the LH-001 brute-force alert for that user and measures that delay too.
5. Removes the demo file. The stored events stay so you can look at them in the dashboard.

Standard library only. The server address can be changed with LOGHAWK_URL.
"""
import json
import os
import statistics
import sys
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

BASE_URL = os.environ.get("LOGHAWK_URL", "http://127.0.0.1:8000").rstrip("/")
INBOX = Path(__file__).resolve().parent.parent / "sample_logs" / "inbox" / "linux_auth"
DEMO_USER = "live_demo_user"
DEMO_IP = "198.51.100.77"          # documentation range, shows as external
LINES = 8
GAP_SECONDS = 1.5
POLL_SECONDS = 0.2
TIMEOUT_SECONDS = 30
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def get_json(path):
    with urllib.request.urlopen(BASE_URL + path, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def syslog_line(now, n):
    """An sshd line in the same format as /var/log/auth.log, stamped with UTC time."""
    stamp = f"{MONTHS[now.month - 1]} {now.day:2d} {now:%H:%M:%S}"
    return (f"{stamp} web01 sshd[{4100 + n}]: Failed password for {DEMO_USER} "
            f"from {DEMO_IP} port {50000 + n} ssh2")


def count_visible():
    query = urllib.parse.urlencode({"q": f"user:{DEMO_USER}", "limit": 500})
    return get_json(f"/api/events?{query}")["total"]


def lh001_alert_visible():
    alerts = get_json("/api/alerts?limit=500")
    items = alerts.get("items", alerts) if isinstance(alerts, dict) else alerts
    for alert in items:
        if alert.get("rule_id") == "LH-001" and alert.get("username") == DEMO_USER:
            return alert
    return None


def fail(message):
    print(f"Stopped: {message}")
    sys.exit(1)


def main():
    try:
        status = get_json("/api/status")
    except Exception as exc:
        fail(f"cannot reach LogHawk at {BASE_URL} ({exc}). Start it first with start.bat or start.sh.")
    if not status.get("tailer", {}).get("running"):
        fail("the inbox tailer is not running (is SIEM_TAIL=0 set?).")
    if status.get("read_only"):
        fail("this server is read-only, so it cannot take new log lines.")

    before = count_visible()
    INBOX.mkdir(parents=True, exist_ok=True)
    demo_file = INBOX / f"live_demo_{datetime.now(timezone.utc):%Y%m%d_%H%M%S}.log"
    print(f"Writing {LINES} failed logins to {demo_file.name}, one every {GAP_SECONDS} s ...")

    written_at = []
    writer_done = threading.Event()

    def write_lines():
        with demo_file.open("a", encoding="utf-8") as fh:
            for n in range(LINES):
                now = datetime.now(timezone.utc)
                fh.write(syslog_line(now, n) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
                written_at.append(time.monotonic())
                time.sleep(GAP_SECONDS)
        writer_done.set()

    seen_at = [None] * LINES
    alert_at = None
    try:
        writer = threading.Thread(target=write_lines, daemon=True)
        writer.start()
        # Poll while the writer runs, so each delay is measured from its own write time.
        deadline = time.monotonic() + LINES * GAP_SECONDS + TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            total = count_visible() - before
            now = time.monotonic()
            for i in range(min(total, len(written_at), LINES)):
                if seen_at[i] is None:
                    seen_at[i] = now
            if alert_at is None and total >= LINES and lh001_alert_visible():
                alert_at = now
            if writer_done.is_set() and all(s is not None for s in seen_at) and alert_at is not None:
                break
            time.sleep(POLL_SECONDS)
        writer.join(timeout=5)
    finally:
        try:
            demo_file.unlink()
        except FileNotFoundError:
            pass

    print()
    print(f"{'line':>4}  {'seen after':>10}")
    latencies = []
    for i in range(LINES):
        if seen_at[i] is None:
            print(f"{i + 1:>4}  {'not seen':>10}")
            continue
        delay = seen_at[i] - written_at[i]
        latencies.append(delay)
        print(f"{i + 1:>4}  {delay:>8.2f} s")
    print()
    if latencies:
        print(f"Events visible in the dashboard: {len(latencies)}/{LINES}")
        print(f"Median delay: {statistics.median(latencies):.2f} s   Worst: {max(latencies):.2f} s")
    if alert_at is not None:
        print(f"LH-001 alert for {DEMO_USER}: raised {alert_at - written_at[-1]:.2f} s after the last line")
    else:
        print(f"No LH-001 alert seen within {TIMEOUT_SECONDS} s (check the Rules page: is LH-001 enabled?)")
    print("Demo file removed. The events stay in the database.")


if __name__ == "__main__":
    main()
