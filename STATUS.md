# STATUS

## Fade (backend, scripts, docs): done and tested
- [x] backend/db.py: SQLite schema, indexes, dedupe by fingerprint, alert upsert, rule state
- [x] backend/normalize.py: parsers for web, linux_auth, windows (fields match rules/detection_rules.yaml)
- [x] backend/ingest.py: parse, store, run detection (failures never stop ingestion)
- [x] backend/simulator.py: 24h baseline plus attack chain (203.0.113.66 and 198.51.100.23), seed, live stream
- [x] backend/main.py: all /api endpoints in PLAN.md, seeds on first start, serves frontend/dist when it exists
- [x] backend/tests/test_pipeline.py: 24 tests, all pass
- [x] start.bat (Python fallback to %LOCALAPPDATA%\Programs\Python\Python312, Node PATH fallback), start.sh, README.md, PLAN.md
- [x] sample_logs/ written by the simulator
- [x] Live check: server starts, seeds 539 events, /api/status, /api/overview, /api/events work
- [x] Tailer: sample_logs/inbox/{web,linux_auth,windows}, *.log/*.jsonl/*.xml only, no re-ingest after restart
- [x] FTS5 free-text search (events_fts), XML Windows events, simulator start/stop/status endpoints
- [x] Attack chain anchored at 01:40 local; encoded PowerShell payload is the full URL (203.0.113.66/a.ps1)
- [x] Overview and Rules fields for Rex's frontend: events_stored, high_open, log_sources, open_alerts_by_severity, timeline all/failed_or_errors, top IPs from alerts, MITRE names, rule logic_summary, mitre_id, last_event_at
- [x] Real DB reseeded (539 events, 16 alerts with the current rules)
- [x] Windows Event Log integration: backend/winlog.py reads Security, System and PowerShell/Operational with wevtutil (opt-in SIEM_WINLOG=1), per-channel checkpoints, access-denied reported per channel. Live: System and PowerShell ingest, Security shows "access denied" without Administrator
- [x] Threat intelligence: backend/threat_intel.py + threat_intel/indicators.csv (IP or CIDR) raise TI-001 alerts, local only, re-runs idempotent. GET /api/threat-intel
- [x] Real-time monitoring: tailer and winlog report last_poll_at in /api/status; backend/demo_live.py writes 8 live log lines and measures the delay (test run: median 0.84 s, LH-001 alert 0.67 s after last line)
- [x] backend/tests/test_winlog_ti.py: 11 tests (winlog parsing, checkpoints, TI matching, idempotence, status); full suite 43 tests pass
- [x] Rex's requests: GET /api/live (cursor feed, 30/5 at start, max 100 per call, detect_latency_s), GET /api/threat-intel/lookup?ip=, events.ingested_at and alerts.created_at (set by triggers, so the rule engine's inserts get them); 1102 fields read from UserData; 4688 uses NewProcessName; "-" fields treated as empty
- [x] backend/tests/test_live.py: 11 tests; full suite 54 tests pass. Test databases are temporary; the real backend/siem.db is not touched by the suite

## Rex (rules, detection, frontend): done and tested
- [x] rules/detection_rules.yaml parses (Rex fixed line 260); each rule has a plain-English `logic:` line for the Rules tab
- [x] backend/detection/: resolves rules to SIEM project\rules; 16 alerts on the seeded data, all 11 rules fire, 0 baseline false positives, re-runs are idempotent
- [x] LH-004 local hour: the engine converts stored UTC to local time before the hour check (fires at 01:52 and 02:05 local)
- [x] frontend/: Vite 8 + React 19 + TS + Tailwind 4 + Recharts 3 + lucide-react. Overview (5 KPIs, 24h stacked timeline, severity and source bars, latest alerts, top IPs, MITRE grid), Alerts (status/severity filters, MITRE links, slide-over drawer with triage summary, status buttons, evidence with raw log), Search (ip:/user:/source:/type:/free text, time range, source pills, pagination, JSON + raw log), Rules (logic summary, enable/disable). Polls every 5s; nav shows the open-alert counter, live dot, newest event, and a live-stream button
- [x] `npm run build` -> frontend/dist; `npm run dev` on :5173 proxies /api to :8000
- [x] Checked in the browser: every tab, drawer status change persists, raw log expands, rule toggle persists via API, live stream adds events (539 -> 552 in 7s) and stops
- [x] tests/test_lh004_local_hour.py: 4 tests prove LH-004 uses the local hour (02:30 local fires, 14:30 local does not, UTC hour is not used)
- [x] 32/32 backend tests pass (`python -m unittest discover -s tests` in backend/); start.bat starts and serves the dashboard on http://localhost:8000
- Note: "Open" in the nav counter and Open KPI means status = open (not yet triaged). Investigating and closed alerts leave the queue.

## Not built yet
- Replacing a log file with a longer file of the same name is not detected by the tailer (offset-based; truncation to a shorter file is handled)
