"""Reads the live Windows event logs with wevtutil and feeds them into LogHawk.

Channels and the event IDs read from each:
- Security: 4624, 4625, 4688, 4720, 4728, 4732, 4756, 1102
- System: 7045 (service installed)
- Microsoft-Windows-PowerShell/Operational: 4104 (script block logging)

Opt-in: start the server with SIEM_WINLOG=1. Reading Security needs an elevated
(Administrator) session. Without it that channel reports "access denied" and the
other channels still work. Each channel keeps a checkpoint (the last EventRecordID
read), so every record is read once, including across restarts.
"""
import logging
import os
import re
import subprocess
import threading
from datetime import datetime, timezone

import db
from ingest import ingest_lines, run_detection_safely

CHANNELS = {
    "Security": (4624, 4625, 4688, 4720, 4728, 4732, 4756, 1102),
    "System": (7045,),
    "Microsoft-Windows-PowerShell/Operational": (4104,),
}
FIRST_RUN_EVENTS = 200   # on the first run, take the newest events and start from there
BATCH = 500              # events per poll per channel
EVENT_RE = re.compile(r"<Event\b.*?</Event>", re.S)
RECORD_RE = re.compile(r"<EventRecordID>(\d+)</EventRecordID>")
log = logging.getLogger("siem.winlog")


class WinLogError(Exception):
    pass


def supported():
    return os.name == "nt"


def split_events(output):
    """wevtutil prints one <Event> element per event. Returns each one as a single line."""
    return [re.sub(r"\s*\r?\n\s*", " ", m.group(0)) for m in EVENT_RE.finditer(output or "")]


def record_id(event_text):
    m = RECORD_RE.search(event_text)
    return int(m.group(1)) if m else None


def build_query(ids, after=None):
    """XPath filter for wevtutil /q: the given event IDs, optionally only records after `after`."""
    id_clause = " or ".join(f"EventID={int(i)}" for i in ids)
    if after is None:
        return f"*[System[({id_clause})]]"
    return f"*[System[({id_clause}) and EventRecordID>{int(after)}]]"


def _run_wevtutil(args):
    try:
        proc = subprocess.run(["wevtutil", *args], capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WinLogError(f"wevtutil could not run: {exc}")
    if proc.returncode != 0:
        text = (proc.stderr or proc.stdout or "").strip()
        if "denied" in text.lower():
            raise WinLogError("access denied: start LogHawk as Administrator to read this log")
        raise WinLogError(text or f"wevtutil exit code {proc.returncode}")
    return proc.stdout


class WinLogReader:
    def __init__(self, channels=CHANNELS, interval=5.0):
        self.channels = channels
        self.interval = interval
        self.errors = {}
        self.lines_ingested = 0
        self.last_poll_at = None
        self._stop = threading.Event()
        self._thread = None
        self._poll_lock = threading.Lock()

    def running(self):
        return bool(self._thread and self._thread.is_alive())

    def start(self):
        if self.running() or not supported():
            return False
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name="siem-winlog")
        self._thread.start()
        return True

    def stop(self):
        self._stop.set()
        if self._thread and self._thread.is_alive() and threading.current_thread() is not self._thread:
            self._thread.join(timeout=5)

    def _checkpoint_key(self, channel):
        return f"winlog:{channel}"

    def _read_channel(self, channel, ids):
        last = db.get_meta(self._checkpoint_key(channel))
        if last is None:
            args = ["qe", channel, f"/q:{build_query(ids)}", f"/c:{FIRST_RUN_EVENTS}",
                    "/rd:true", "/f:xml"]          # newest first
        else:
            args = ["qe", channel, f"/q:{build_query(ids, after=last)}", f"/c:{BATCH}",
                    "/rd:false", "/f:xml"]         # oldest unread first
        events = split_events(_run_wevtutil(args))
        if not events:
            return 0
        result = ingest_lines("windows", events, run_detect=False)
        ids_seen = [i for i in (record_id(e) for e in events) if i is not None]
        if ids_seen:
            db.set_meta(self._checkpoint_key(channel), str(max(ids_seen)))
        return result["accepted"]

    def poll_once(self):
        """Read new events from every channel. Returns the number of new events stored."""
        if not supported():
            return 0
        total = 0
        with self._poll_lock:
            for channel, ids in self.channels.items():
                try:
                    total += self._read_channel(channel, ids)
                    self.errors.pop(channel, None)
                except WinLogError as exc:
                    message = str(exc)
                    if self.errors.get(channel) != message:
                        log.warning("%s: %s", channel, message)
                    self.errors[channel] = message
            if total:
                run_detection_safely()
        self.lines_ingested += total
        self.last_poll_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return total

    def status(self):
        return {
            "enabled": True,
            "supported": supported(),
            "running": self.running(),
            "lines_ingested": self.lines_ingested,
            "last_poll_at": self.last_poll_at,
            "channels": {
                channel: {
                    "last_record_id": db.get_meta(self._checkpoint_key(channel)),
                    "error": self.errors.get(channel),
                }
                for channel in self.channels
            },
        }

    def _run(self):
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception:  # keep polling even if one pass fails
                log.exception("Windows event log poll failed")
            self._stop.wait(self.interval)
