#!/usr/bin/env bash
# Report whether the SOC Platform backend is running and answering.
set -eu
DATA_DIR="${SOC_DATA_DIR:-$HOME/.local/share/soc-platform}"
if [ -f "$DATA_DIR/soc.env" ]; then set -a; . "$DATA_DIR/soc.env"; set +a; fi
PID_FILE="${SOC_DATA_DIR:-$DATA_DIR}/soc.pid"
if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
  echo "Process: running (pid $(cat "$PID_FILE"))"
else
  echo "Process: not running"
fi
python3 - <<'PY'
import os, urllib.request
host = os.environ.get("SOC_HOST", "127.0.0.1")
port = os.environ.get("SOC_PORT", "8765")
try:
    with urllib.request.urlopen(f"http://{host}:{port}/api/health", timeout=3) as r:
        print("Health:", r.status, r.read().decode("utf-8", "replace")[:200])
except Exception as exc:
    print("Health: unreachable -", exc)
PY
