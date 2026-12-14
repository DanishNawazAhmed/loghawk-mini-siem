# LogHawk: a mini SIEM

LogHawk reads logs from web servers, Linux logins and Windows security events, looks for attack patterns, and shows the results in a dark dashboard. A SIEM (Security Information and Event Management tool) is the tool security teams use to spot attacks in their logs.

**Live demo (read-only):** https://loghawk-mini-siem.vercel.app

## Run it

1. Install **Python 3.11 or newer** (from python.org). On Windows, tick "Add python.exe to PATH" during setup.
2. Optional, for the dashboard: install **Node.js LTS** (from nodejs.org).
3. Start the app:
   - **Windows:** double-click `start.bat`
   - **macOS / Linux:** run `./start.sh`
4. Open **http://localhost:8000**.

The first start fills the database with 24 hours of sample logs, including a simulated attack, so the dashboard has something to show.

## What you see

- **Overview:** key numbers, a 24-hour timeline, severity and log-source bars, latest alerts, top suspicious IPs, and a MITRE ATT&CK grid (MITRE ATT&CK is a public list of attacker techniques).
- **Live:** polls the server every 2 seconds and shows new events and alerts as they arrive, with the measured detection latency for each alert and the state of every collector (log folder watcher, Windows Event Log, simulator, threat-intel feed). The hosted demo is read-only with no live sources, so there the feed stays still.
- **Threat Intel:** look up any IP against the local indicator list, see which logged IPs matched (TI-001 alerts), and open AbuseIPDB, VirusTotal or Shodan for a second opinion. Matched IPs get a **TI** tag on every screen.
- **Alerts:** click one to open its triage panel: a plain-English summary, the evidence events, and buttons to mark it investigating or closed.
- **Search:** find events with `ip:`, `user:`, `host:`, `source:`, `type:`, `severity:` or `code:` filters, plus free text (full-text search with SQLite FTS5). Example: `source:windows type:log_cleared`.
- **Rules:** the 11 detection rules, each with an on/off switch.

| Overview | Alert triage |
|---|---|
| ![Overview](docs/screenshots/1-overview.png) | ![Alert drawer](docs/screenshots/2-alert-drawer.png) |
| **Search** | **Rules** |
| ![Search](docs/screenshots/3-search.png) | ![Rules](docs/screenshots/4-rules.png) |

## Log sources

| source_type | Logs it reads |
|---|---|
| `web` | Nginx or Apache access logs (combined format) |
| `linux_auth` | Linux `auth.log` lines (SSH logins, sudo, user and group changes) |
| `windows` | Windows events as JSON (one object per line) or single-line Event XML: 4624, 4625, 4688, 4720, 4728, 4732, 4756, 4104, 7045, 1102 |

### Live Windows event logs (optional)

Set `SIEM_WINLOG=1` before starting LogHawk and it reads this PC's own logs every 5 seconds:

- **Security**: 4624, 4625, 4688, 4720, 4728, 4732, 4756, 1102
- **System**: 7045 (service installed)
- **PowerShell/Operational**: 4104 (script block logging)

```powershell
$env:SIEM_WINLOG = "1"; .\start.bat
```

Reading the Security log requires running as administrator. Without it, LogHawk shows "access denied" for that channel and still reads the other two. Each record is read once, even after a restart.

### Threat intelligence

`threat_intel/indicators.csv` is a list of bad IP addresses or ranges (`indicator,label,severity`). Any stored event from a listed IP raises a **TI-001** alert. Everything runs locally, with no internet lookups and no API key. The file ships with two demo entries (the attacker and the password-spray source from the simulator). Edit it to add your own. LogHawk re-reads the file on each detection pass, so changes apply on the next log that arrives.

### Real-time monitoring demo

With the server running:

```powershell
cd backend
python demo_live.py
```

It writes 8 failed SSH logins into the inbox, one every 1.5 seconds, and times how long each takes to reach the database and the LH-001 brute-force alert. On the test run used to build this, the median was 0.84 seconds. Set `LOGHAWK_URL` if the server is not on `http://127.0.0.1:8000`. The demo file is removed afterwards.

## Drop log files in the inbox

LogHawk also watches folders and reads new lines as they are added:

- `sample_logs/inbox/web/` (web access logs)
- `sample_logs/inbox/linux_auth/` (auth.log lines)
- `sample_logs/inbox/windows/` (Windows events, JSON or XML)

Only files ending in `.log`, `.jsonl` or `.xml` are read. Each line is stored once, even after a restart. Set `SIEM_TAIL=0` to turn the watcher off.

## Send your own logs

Send lines to the API. Duplicate lines are stored once.

```bash
curl -X POST http://localhost:8000/api/ingest \
  -H "Content-Type: application/json" \
  -d '{"source_type": "linux_auth", "lines": ["Dec 14 10:00:00 web01 sshd[1234]: Failed password for root from 203.0.113.5 port 5000 ssh2"]}'
```

The response shows how many lines were `accepted`, how many were `duplicates`, and any `errors`.

## Simulator

- `python backend/simulator.py`: fills the database if it is empty.
- `python backend/simulator.py --force`: clears events and alerts, then reseeds.
- `python backend/simulator.py --stream` (or `--live`): keeps sending live events until Ctrl+C.
- In the dashboard, the stream toggle does the same thing (`POST /api/simulator/start` and `/stop`, or `POST /api/simulator/stream`).
- The attack chain happens at 01:40 local time on the most recent night in the last 24 hours.
- The sample files are written to `sample_logs/`.
- Set `SIEM_SEED=0` to start without sample data.

## Tests

```bash
cd backend
python -m unittest discover -s tests -v
```

The tests use a temporary database, so your data is never touched.

## Deploy a public demo on Vercel

The repo deploys to Vercel as-is: the React dashboard is served as static files and the FastAPI backend runs as one Python function under `/api` (`api/index.py`, settings in `vercel.json`).

1. Push the project to a GitHub repository.
2. On vercel.com, choose **Add New → Project**, import the repository, and keep the defaults (the settings come from `vercel.json`).
3. Click **Deploy**. The dashboard is live at `https://<project>.vercel.app` in a few minutes.

How the demo differs from a local run:
- **Read-only.** Only GET requests reach the API, so visitors can browse alerts, search and rules but can't change status, toggle rules, ingest logs or start the live stream. The dashboard shows a "Read-only demo" badge. Set `SIEM_READONLY=0` in the Vercel project's environment variables to turn this off.
- **Fresh data on each cold start.** Vercel functions can only write to `/tmp`, so the database lives there and the simulator re-seeds 24 hours of data (about 1 second) whenever a new instance starts.
- **No inbox watcher** (`SIEM_TAIL=0`): there is no always-on process to tail files.

## Folder layout

```
backend/        FastAPI app, SQLite storage, parsers, simulator, detection engine, tests
rules/          detection_rules.yaml (the 11 rules, LH-001 to LH-011)
frontend/       React dashboard (built with Vite)
sample_logs/    sample log files written by the simulator
threat_intel/   indicators.csv, the local threat indicator list
backend/winlog.py       live Windows event log reader (opt-in, SIEM_WINLOG=1)
backend/threat_intel.py threat indicator matching (TI-001 alerts)
backend/demo_live.py    real-time monitoring demo
api/index.py    Vercel entry point (read-only public demo)
vercel.json     Vercel build and routing settings
start.bat       Windows launcher
start.sh        macOS/Linux launcher
PLAN.md         the shared design: data fields and API contract
```

## API summary

| Method | Path | What it does |
|---|---|---|
| POST | `/api/ingest` | Send log lines |
| GET | `/api/overview` | Dashboard numbers |
| GET | `/api/alerts` | List alerts (filters: `status`, `severity`) |
| GET | `/api/alerts/{id}` | One alert with its evidence |
| PATCH | `/api/alerts/{id}` | Change status: open, investigating, closed |
| GET | `/api/events` | Search events (`q`, `source`, `from`, `to`) |
| GET | `/api/events/{id}` | One event with its raw log line |
| GET | `/api/rules` | List rules |
| PATCH | `/api/rules/{rule_id}` | Turn a rule on or off |
| POST | `/api/simulator/stream` | Start or stop live events (`{"enabled": true/false}`) |
| POST | `/api/simulator/start` | Start live events |
| POST | `/api/simulator/stop` | Stop live events |
| GET | `/api/simulator/status` | Live events on or off, and how many were sent |
| GET | `/api/status` | Health, counts, inbox watcher and Windows log reader state (with last poll time) |
| GET | `/api/threat-intel` | Loaded indicators and the TI-001 alerts they raised |
| GET | `/api/threat-intel/lookup?ip=` | Check one IP against the indicator list |
| GET | `/api/live?after_id=&after_alert_id=` | New events and alerts since your last poll, with log-to-alert delay |

The interactive API page is at http://localhost:8000/docs once the server runs.

## Notes

- Data is stored in `backend/siem.db` (SQLite). Delete that file to start over.
- All times are stored as UTC. Sample data is written in UTC. Real Linux `auth.log` lines carry the machine's local time and have no year or time zone, so the parser reads them as UTC. If the server is not on UTC, those lines show up shifted by the local offset (for example 5.5 hours for India). Check the machine's time zone before trusting times from real Linux logs.
- The threat indicator list is local. The app never looks up an IP online.
- Nothing is sent to the internet. The app only listens on 127.0.0.1 (unless you deploy the read-only demo above).
- IP addresses are classed as internal only when they fall in the private ranges (10/8, 172.16/12, 192.168/16, loopback, link-local). Documentation ranges such as 203.0.113.0/24 count as external.
