#!/usr/bin/env bash
# Report whether the SOC Platform backend is running and answering.
# soc.env is parsed for host/port only, never sourced.
set -eu
DATA_DIR="${SOC_DATA_DIR:-$HOME/.local/share/soc-platform}"
HOST="${SOC_HOST:-127.0.0.1}"
PORT="${SOC_PORT:-8765}"
if [ -f "$DATA_DIR/soc.env" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      SOC_HOST=*) HOST="${line#SOC_HOST=}" ;;
      SOC_PORT=*) PORT="${line#SOC_PORT=}" ;;
      SOC_DATA_DIR=*) DATA_DIR="${line#SOC_DATA_DIR=}" ;;
    esac
  done < "$DATA_DIR/soc.env"
fi
PID_FILE="$DATA_DIR/soc.pid"
RUNNING=0
if [ -f "$PID_FILE" ]; then
  PID="$(cat "$PID_FILE")"
  case "$PID" in ''|*[!0-9]*) PID="";; esac
  if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
    if [ ! -r "/proc/$PID/cmdline" ] || tr '\0' ' ' < "/proc/$PID/cmdline" | grep -Eq '(^| )-m soc serve( |$)'; then
      RUNNING=1
    fi
  fi
fi
if [ "$RUNNING" = 1 ]; then echo "Process: running (pid $PID)"; else echo "Process: not running"; fi
SOC_HOST="$HOST" SOC_PORT="$PORT" python3 - <<'PY'
import os, re, urllib.request
host = os.environ.get("SOC_HOST", "127.0.0.1").strip().strip('"')
port = os.environ.get("SOC_PORT", "8765").strip().strip('"')
# Plain host/port only: status must not become a request to an
# arbitrary URL smuggled through the env file.
if not re.fullmatch(r"[A-Za-z0-9.\-:\[\]]+", host) or not port.isdigit():
    print("Health: not checked (SOC_HOST/SOC_PORT not plain host/port)")
    raise SystemExit(0)
scheme = "https" if os.environ.get("SOC_TLS_CERT") else "http"
try:
    with urllib.request.urlopen(f"{scheme}://{host}:{port}/api/health", timeout=3) as r:
        print("Health:", r.status, r.read().decode("utf-8", "replace")[:200])
except Exception as exc:
    print("Health: unreachable -", exc)
PY
