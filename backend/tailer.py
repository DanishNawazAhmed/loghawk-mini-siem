"""Watch sample_logs/inbox/<source>/ and ingest lines as they are appended.

Drop or append log files into one of these folders:
    sample_logs/inbox/web/          Nginx or Apache access logs
    sample_logs/inbox/linux_auth/   auth.log lines
    sample_logs/inbox/windows/      one Windows event per line (JSON or Event XML)

The tailer remembers how far it has read each file (byte offset, stored in the meta
table), so a restart continues where it stopped. Only complete lines are read. If a
file gets smaller, it is read again from the start. Duplicate lines are skipped by
fingerprint, so re-reading is harmless.
"""
import logging
import threading
from datetime import datetime, timezone
from pathlib import Path

import db
from ingest import ingest_lines, run_detection_safely

BASE_DIR = Path(__file__).resolve().parent.parent
INBOX = BASE_DIR / "sample_logs" / "inbox"
SOURCES = ("web", "linux_auth", "windows")
TAIL_SUFFIXES = (".log", ".jsonl", ".xml")  # other files in the inbox are ignored
log = logging.getLogger("siem.tailer")


def ensure_inbox(root=INBOX):
    for source in SOURCES:
        (Path(root) / source).mkdir(parents=True, exist_ok=True)


class Tailer:
    def __init__(self, root=INBOX, interval=2.0):
        self.root = Path(root)
        self.interval = interval
        self.lines_ingested = 0
        self.last_poll_at = None
        self._stop = threading.Event()
        self._thread = None
        self._poll_lock = threading.Lock()

    def running(self):
        return bool(self._thread and self._thread.is_alive())

    def start(self):
        if self.running():
            return False
        ensure_inbox(self.root)
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name="siem-tailer")
        self._thread.start()
        return True

    def stop(self):
        self._stop.set()
        if self._thread and self._thread.is_alive() and threading.current_thread() is not self._thread:
            self._thread.join(timeout=5)

    def _key(self, path):
        return "tail:" + path.relative_to(self.root).as_posix()

    def poll_once(self):
        """Read new complete lines from every inbox file. Returns the number of new events."""
        ensure_inbox(self.root)
        accepted_total = 0
        with self._poll_lock:
            for source in SOURCES:
                for path in sorted((self.root / source).glob("*")):
                    if path.is_file() and path.suffix.lower() in TAIL_SUFFIXES:
                        try:
                            accepted_total += self._read_file(source, path)
                        except OSError as exc:
                            log.warning("cannot read %s: %s", path, exc)
            if accepted_total:
                run_detection_safely()
        self.lines_ingested += accepted_total
        self.last_poll_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return accepted_total

    def _read_file(self, source, path):
        key = self._key(path)
        offset = int(db.get_meta(key) or 0)
        size = path.stat().st_size
        if size < offset:  # truncated or replaced: start over
            offset = 0
        if size == offset:
            return 0
        with path.open("rb") as fh:
            fh.seek(offset)
            chunk = fh.read(size - offset)
        end = chunk.rfind(b"\n")
        if end == -1:  # the last line is still being written
            return 0
        complete = chunk[:end + 1]
        lines = complete.decode("utf-8", errors="replace").splitlines()
        result = ingest_lines(source, lines, run_detect=False)
        db.set_meta(key, offset + len(complete))
        if result["errors"]:
            log.info("%s: %d lines could not be parsed", path.name, len(result["errors"]))
        return result["accepted"]

    def _run(self):
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception:  # keep polling even if one pass fails
                log.exception("tailer pass failed")
            self._stop.wait(self.interval)
