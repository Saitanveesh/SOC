#!/usr/bin/env bash
# Start the SOC Platform backend (serves the API and web/ console).
# Configure with SOC_DATA_DIR, SOC_HOST, SOC_PORT or $SOC_DATA_DIR/soc.env.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DATA_DIR="${SOC_DATA_DIR:-$HOME/.local/share/soc-platform}"
if [ -f "$DATA_DIR/soc.env" ]; then set -a; . "$DATA_DIR/soc.env"; set +a; fi
DATA_DIR="${SOC_DATA_DIR:-$DATA_DIR}"
mkdir -p "$DATA_DIR/logs"
PID_FILE="$DATA_DIR/soc.pid"
if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
  echo "Already running (pid $(cat "$PID_FILE")). Use deployment/status.sh."
  exit 0
fi
export SOC_DATA_DIR="$DATA_DIR" PYTHONPATH="$ROOT/src"
echo "Starting SOC Platform on ${SOC_HOST:-127.0.0.1}:${SOC_PORT:-8765} (data: $DATA_DIR)"
MODE_ARGS=""
if [ -n "${SOC_MODE:-}" ]; then MODE_ARGS="--mode $SOC_MODE"; fi
if [ -n "${SOC_CONFIG:-}" ]; then MODE_ARGS="$MODE_ARGS --config $SOC_CONFIG"; fi
# shellcheck disable=SC2086
nohup python3 -m soc serve --db "${SOC_DB:-$DATA_DIR/soc.db}" --host "${SOC_HOST:-127.0.0.1}" --port "${SOC_PORT:-8765}" $MODE_ARGS >>"$DATA_DIR/logs/soc.log" 2>&1 &
echo $! > "$PID_FILE"
echo "Started (pid $(cat "$PID_FILE")). Log: $DATA_DIR/logs/soc.log"
