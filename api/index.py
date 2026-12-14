"""Vercel entry point: serves the FastAPI backend as one Python function under /api.

Vercel functions can only write to /tmp and have no always-on process, so this demo:
- keeps the SQLite database and the sample log files in /tmp and seeds them with simulated data on a cold start,
- turns off the log-folder tailer,
- runs read-only (only GET requests), so visitors can look around but change nothing.
Each value can be overridden with an environment variable in the Vercel project settings.
"""
import os
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(BACKEND))

os.environ.setdefault("SIEM_DB", "/tmp/siem.db")
os.environ.setdefault("SIEM_SAMPLE_DIR", "/tmp/sample_logs")
os.environ.setdefault("SIEM_TAIL", "0")
os.environ.setdefault("SIEM_READONLY", "1")

import main  # noqa: E402  (needs the path and environment above)

main.prepare()  # seed now, in case the platform skips the startup (lifespan) hook
app = main.app
