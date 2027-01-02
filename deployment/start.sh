#!/usr/bin/env bash
# Start the SOC Platform backend (serves the API and web/ console).
# Configure with SOC_DATA_DIR, SOC_HOST, SOC_PORT or $SOC_DATA_DIR/soc.env.
# soc.env is parsed as KEY=VALUE lines, never sourced: a tampered env
# file must not run shell code (same rule as verify-install.sh).
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DATA_DIR="${SOC_DATA_DIR:-$HOME/.local/share/soc-platform}"
if [ -f "$DATA_DIR/soc.env" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue;; esac
    key="${line%%=*}"; value="${line#*=}"
    case "$key" in *[!A-Z0-9_]*|'') continue;; esac
    case "$value" in \"*\") value="${value#\"}"; value="${value%\"}";; esac
    export "$key=$value"
  done < "$DATA_DIR/soc.env"
fi
DATA_DIR="${SOC_DATA_DIR:-$DATA_DIR}"
mkdir -p "$DATA_DIR/logs"
PID_FILE="$DATA_DIR/soc.pid"
# A pid file alone proves nothing: pids are reused. Only treat the
# server as running when that pid is actually our serve process.
soc_pid_running() {
  pid="$1"
  case "$pid" in ''|*[!0-9]*) return 1;; esac
  kill -0 "$pid" 2>/dev/null || return 1
  [ -r "/proc/$pid/cmdline" ] || return 0
  tr '\0' ' ' < "/proc/$pid/cmdline" | grep -Eq '(^| )-m soc serve( |$)'
}
if [ -f "$PID_FILE" ] && soc_pid_running "$(cat "$PID_FILE")"; then
  echo "Already running (pid $(cat "$PID_FILE")). Use deployment/status.sh."
  exit 0
fi
HOST="${SOC_HOST:-127.0.0.1}"
PORT="${SOC_PORT:-8765}"
case "$PORT" in ''|*[!0-9]*) echo "SOC_PORT must be a number: $PORT" >&2; exit 2;; esac
case "$HOST" in ''|*[[:space:]/@]*) echo "SOC_HOST is not a plain host: $HOST" >&2; exit 2;; esac
ARGS=(serve --db "${SOC_DB:-$DATA_DIR/soc.db}" --host "$HOST" --port "$PORT")
if [ -n "${SOC_MODE:-}" ]; then
  case "$SOC_MODE" in development|laboratory) ARGS+=(--mode "$SOC_MODE");;
    *) echo "SOC_MODE must be development or laboratory: $SOC_MODE" >&2; exit 2;; esac
fi
if [ -n "${SOC_CONFIG:-}" ]; then ARGS+=(--config "$SOC_CONFIG"); fi
export SOC_DATA_DIR="$DATA_DIR" PYTHONPATH="$ROOT/src"
echo "Starting SOC Platform on $HOST:$PORT (data: $DATA_DIR)"
nohup python3 -m soc "${ARGS[@]}" >>"$DATA_DIR/logs/soc.log" 2>&1 &
echo $! > "$PID_FILE"
echo "Started (pid $(cat "$PID_FILE")). Log: $DATA_DIR/logs/soc.log"
