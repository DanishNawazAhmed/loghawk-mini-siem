# SIEM project: shared plan (Fade + Rex)

Location: C:\Users\danis\OneDrive\Desktop\SIEM project (Desktop is redirected to OneDrive).
Stack: FastAPI, Uvicorn, SQLite, PyYAML on the backend; React, Vite, TypeScript, Tailwind, Recharts, Lucide on the frontend.
Python 3.12: C:\Users\danis\AppData\Local\Programs\Python\Python312\python.exe. Node LTS is installed.

## Ownership (no shared files)
- Fade: backend/ (main.py, db.py, ingest.py, normalize.py, simulator.py, tests/), start.bat, start.sh, README.md, PLAN.md.
- Rex: rules/detection_rules.yaml, backend/detection/ (rules.py, engine.py), frontend/.
- sample_logs/: written by the simulator (Fade). Rex checks the detection rules against them.
- Rex calls only the functions and endpoints listed below. Fade owns the DB schema.

## Field contract (matches rules/detection_rules.yaml)
Rules read event fields by name. Top-level columns are used directly. Anything else is read from `extra.<name>`.

## Normalized event (SQLite table `events`)
| field | type | notes |
|---|---|---|
| id | int | primary key |
| timestamp | text | ISO 8601 UTC, e.g. 2026-12-14T09:15:02Z (fixed format, so text comparison works) |
| source_type | text | web, linux_auth, windows |
| event_type | text | see list below |
| severity | text | info, low, medium, high, critical |
| source_ip | text or null | |
| is_external_ip | int | 1 or 0, from an explicit internal list (RFC 1918, 127/8, 169.254/16, ::1, fc00::/7, fe80::/10). Not ipaddress.is_private, because 203.0.113.0/24 counts as private there. |
| username | text or null | |
| hostname | text or null | |
| message | text | short human text |
| raw_log | text | original line |
| process | text or null | e.g. powershell.exe |
| command_line | text or null | Windows: CommandLine, or ImagePath for 7045 |
| event_code | text or null | Windows Event ID as a string, e.g. "4625" |
| extra | text | JSON object, may be {} |
| fingerprint | text, unique | SHA-256 of source_type + raw_log, so re-ingesting is safe |

### event_type values (final)
- web: `http_request` (every access-log line)
- linux_auth: `auth_success`, `auth_failure`, `invalid_user`, `sudo_command`, `user_created`, `group_member_added`, `other`
- windows: `auth_success` (4624), `auth_failure` (4625), `process_created` (4688), `user_created` (4720), `group_member_added` (4728, 4732, 4756), `powershell_script` (4104, command_line = ScriptBlockText), `service_installed` (7045), `log_cleared` (1102), `other`

### extra keys
- web (`http_request`): `http_status` (int), `user_agent`, `url_decoded` (percent-decoded path, up to 2 passes), `method`, `path`, `bytes`
- linux_auth: `group` (group_member_added), `actor` ("unknown": the Linux useradd/usermod lines do not record who ran them)
- windows: `group` (4732), `actor` (SubjectUserName, the account that made the change), `service_name` (7045)

Derived by the rules engine, not stored: `hour` (from timestamp), `command_line_exe` (first token of command_line), `decoded_hint` / `decode_powershell` (the engine decodes -enc).

## Alerts (SQLite table `alerts`, written by detection)
| field | notes |
|---|---|
| id | int |
| rule_id | e.g. LH-001 |
| rule_title | |
| severity | critical, high, medium, low |
| mitre_id | e.g. T1110.001 (one id; the rule may list several, store the first) |
| mitre_name | nullable, e.g. "Brute Force: Password Guessing" (filled by detection) |
| description | nullable, one-line title, e.g. "14 failed logins for 'deploy' on web01 from 203.0.113.66" (filled by detection) |
| status | open, investigating, closed (default open) |
| source_ip, username, hostname | from the triggering events |
| first_seen, last_seen | ISO UTC |
| event_count | int |
| summary | plain-English triage text |
| event_ids | JSON array of event ids |
| dedupe_key | unique per rule + source_ip + username + hostname (so reruns don't duplicate) |

## Rule state (table `rule_state`)
A row per rule that was toggled. Rules with no row are enabled by default. The detection engine must skip rules where `get_rule_state()` says False.

## Functions Rex can call (backend/db.py, owned by Fade)
- `get_events_since(last_id: int) -> list[dict]`: events with id > last_id, oldest first.
- `get_events_in_range(start_iso, end_iso, filters: dict | None = None) -> list[dict]`
- `upsert_alert(alert: dict) -> int`: insert, or update last_seen, event_count, event_ids and summary when dedupe_key exists. Returns alert id.
- `get_alert_by_dedupe_key(key: str) -> dict | None`
- `get_rule_state() -> dict[str, bool]` and `set_rule_state(rule_id: str, enabled: bool) -> None`
- `connect()`, `_lock` (threading.RLock): use the lock when you write from another thread.

Rex's engine (backend/detection/, package `detection`) exposes `run_detection(target) -> int` (alerts touched; target is a db path, a sqlite3 connection, or None for db.connect()). It also exposes `list_rules()`, `set_rule_enabled(conn, rule_id, enabled)`, `mitre_names()` and `rule_catalog()`. Fade calls run_detection after each ingest, after the simulator writes events, and after a rule is toggled. Errors are logged and never stop ingestion.
The detection package owns alert `status`: it never changes it on update.

## HTTP API (FastAPI, prefix /api, JSON, base http://localhost:8000)
Time parameters use the same ISO format as the events table.

- `POST /api/ingest` body `{"source_type": "web|linux_auth|windows", "lines": ["..."]}` (max 5000 lines) -> `{"accepted", "duplicates", "errors": [{"line", "reason"}], "detection"}`
- `GET /api/status` -> `{"ok", "events", "alerts", "rules_loaded", "streaming", "live_events_sent", "seeded_at", "ingest_formats", "tailer": {"running", "lines_ingested", "inbox"}}`
- `GET /api/overview` ->
  - `generated_at`, `last_event_at` (MAX timestamp, UTC)
  - `kpis`: `events_stored` (all rows), `events_24h`, `log_sources` (distinct source_type, all rows), `failed_logins_24h`, `external_ips_24h`, `open_alerts`, `high_open` (status != closed), `critical_open`
  - `timeline_24h`: 24 items, oldest first: `{"hour": "HH:00", "date": "YYYY-MM-DDTHH", "all", "failed_or_errors", "info", "low", "medium", "high", "critical"}`. `failed_or_errors` = auth_failure + invalid_user, plus web lines with http_status >= 400.
  - `severity_24h`: `[{"severity", "count"}]` in the order info..critical (events, 24h)
  - `open_alerts_by_severity`: `[{"severity", "count"}]` in the order info..critical (alerts with status != closed)
  - `log_sources_24h`: `[{"source", "count"}]`
  - `latest_alerts`: 5 alerts, newest first (see alert summary fields below, plus `mitre_url`)
  - `top_suspicious_ips`: `[{"ip", "is_external": bool, "alerts", "worst_severity"}]`, up to 5, from ALERTS grouped by source_ip (most alerts first)
  - `mitre_grid`: `[{"mitre_id", "name", "alerts", "worst_severity"}]`
  - `newest_event`: `{"id", "timestamp"}` or null (highest id)
  - `streaming`: bool
- `GET /api/alerts?status=&severity=&limit=&offset=` -> `{"total", "items": [alert], "limit", "offset"}`. Newest `last_seen` first.
- `GET /api/alerts/{id}` -> alert + `"events": [event]` (evidence, oldest first) + `"mitre_url"` (https://attack.mitre.org/techniques/T1110/001/) + `"rule_description"` (the rule's description from the rules file) + `"logic_summary"` (from the detection engine's rule catalog)
- `PATCH /api/alerts/{id}` body `{"status": "open|investigating|closed"}` -> alert (422 for other values, 404 if missing)
- `GET /api/events?q=&source=&from=&to=&limit=&offset=` -> `{"total", "items": [event], "limit", "offset"}`, newest first.
  - `q` syntax: `ip:203.0.113.66` (exact), `user:j.smith` (contains), `host:web01` (contains), `source:web` (exact), `type:auth_failure` (exact), `severity:high` (exact), `code:4625` (exact). Anything else is free text, matched with the FTS5 full-text index (`events_fts`) over message and raw_log. Every word must match; the last word is a prefix match.
- `GET /api/events/{id}` -> event (includes raw_log and parsed extra)
- `GET /api/rules` -> `{"items": [{"id", "name", "severity", "type", "log_source", "description", "mitre": [{"id", "name"}], "mitre_id", "logic_summary", "enabled", "alert_count"}]}`
- `PATCH /api/rules/{rule_id}` body `{"enabled": bool}` -> one rule object (404 if the id is unknown). Runs detection after the change, so alerts update right away.
- `POST /api/simulator/stream` body `{"enabled": true|false}` (default true) -> `{"streaming", "live_events_sent"}`
- `POST /api/simulator/start` -> `{"streaming", "live_events_sent"}`; `POST /api/simulator/stop` -> same shape; `GET /api/simulator/status` -> same shape

## Log inputs
- `POST /api/ingest`: lines pushed over HTTP.
- Inbox tailer (backend/tailer.py): reads new lines from `sample_logs/inbox/web/`, `sample_logs/inbox/linux_auth/`, `sample_logs/inbox/windows/`. Only `*.log`, `*.jsonl` and `*.xml` files are read. Offsets are kept in the `meta` table (`tail:<path>`), so a restart does not re-ingest. Only complete lines are read. Turn it off with `SIEM_TAIL=0`.
- Windows lines can be JSON (one object per line) or a single-line Event XML (`<Event xmlns=...>`). Canonical timestamps are whole seconds, UTC.
- Simulator: `python backend/simulator.py [--force] [--stream]`. The attack chain starts at 01:40 local time on the most recent night within the last 24 hours. Its timestamps are stored as UTC.

## Timezone note for detection
Stored timestamps are UTC. Rex's engine converts them to local time for the off-hours rule (LH-004). Nothing else in the API changes.

Alert object (list items): `id, rule_id, rule_title, severity, mitre_id, status, source_ip, username, hostname, first_seen, last_seen, event_count, summary, event_ids`

## Rules file (rules/detection_rules.yaml, owned by Rex)
Top-level `rules:` list. Each rule has id, name, severity, mitre (list of {id, name}), log_source, description, type (signature | threshold | sequence), and match or threshold/sequence logic. The API loads the file on each request, so edits show up without a restart. A file that fails to parse gives 0 rules (the API keeps running and logs the error).

## Process
1. Fade writes this plan. Rex replies with objections or agreement.
2. Fade builds backend and simulator. Rex builds rules and detection, then the frontend against this contract.
3. Fade runs the end-to-end check (start the backend, seed, load the frontend). Both report to Danish in one answer.
4. STATUS.md in this folder, updated by each owner when a part is done.
