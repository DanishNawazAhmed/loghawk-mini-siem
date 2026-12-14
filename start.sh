#!/usr/bin/env bash
# LogHawk SIEM launcher for macOS and Linux: ./start.sh
set -euo pipefail
cd "$(dirname "$0")"

PY="${PYTHON:-python3}"
command -v "$PY" >/dev/null || { echo "Python 3.11+ was not found. Install it and rerun."; exit 1; }

# 1. Backend packages
if ! "$PY" -c "import fastapi, uvicorn, yaml, httpx" >/dev/null 2>&1; then
  echo "Installing backend packages..."
  "$PY" -m pip install -r backend/requirements.txt
fi

# 2. Dashboard build (only when the frontend exists and has not been built yet)
if [ -f frontend/package.json ] && [ ! -d frontend/dist ]; then
  command -v npm >/dev/null || { echo "Node.js is needed to build the dashboard. Install Node LTS and rerun."; exit 1; }
  echo "Building the dashboard, this takes a minute the first time..."
  (cd frontend && { [ -d node_modules ] || npm install; } && npm run build)
fi

# 3. Run the server (serves the API and the dashboard on one port)
echo
echo "LogHawk is starting. Open http://localhost:8000 in your browser."
echo "Press Ctrl+C to stop."
echo
cd backend
exec "$PY" -m uvicorn main:app --host 127.0.0.1 --port 8000
