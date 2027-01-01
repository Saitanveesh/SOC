#!/usr/bin/env bash
# Stop the SOC Platform backend started by deployment/start.sh.
set -eu
DATA_DIR="${SOC_DATA_DIR:-$HOME/.local/share/soc-platform}"
PID_FILE="$DATA_DIR/soc.pid"
if [ ! -f "$PID_FILE" ]; then echo "Not running (no pid file)."; exit 0; fi
PID="$(cat "$PID_FILE")"
if kill -0 "$PID" 2>/dev/null; then
  kill "$PID"
  for _ in 1 2 3 4 5; do kill -0 "$PID" 2>/dev/null || break; sleep 1; done
  if kill -0 "$PID" 2>/dev/null; then echo "Still running; not forcing. Check pid $PID."; exit 1; fi
  echo "Stopped (pid $PID)."
else
  echo "Not running (stale pid file removed)."
fi
rm -f "$PID_FILE"
