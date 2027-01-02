#!/usr/bin/env bash
# Health verification for a SOC Platform installation. Read-only:
# changes nothing, downloads nothing, prints no secret values.
# Usage: deployment/health-check.sh
#   Always: install verification + process/health-endpoint check
#   (the platform must be started first, see deployment/start.sh).
#   With SOC_CONFIG set to the private lab config: also platform
#   verification in SOC_MODE (default laboratory) and the real
#   Proxmox and Wazuh health checks. A down service fails here;
#   it is never reported as healthy.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DATA_DIR="${SOC_DATA_DIR:-$HOME/.local/share/soc-platform}"
FAIL=0

echo "== Install verification"
if ! "$ROOT/deployment/verify-install.sh"; then FAIL=1; fi

echo "== Process and health endpoint"
STATUS_OUT="$("$ROOT/deployment/status.sh" || true)"
printf '%s\n' "$STATUS_OUT"
case "$STATUS_OUT" in
  *"Health: 200"*) echo "OK   health endpoint" ;;
  *) echo "FAIL health endpoint (start the platform, then re-run)"; FAIL=1 ;;
esac

if [ -n "${SOC_CONFIG:-}" ]; then
  DB="${SOC_DB:-$DATA_DIR/soc.db}"
  MODE="${SOC_MODE:-laboratory}"
  case "$MODE" in
    development|laboratory) ;;
    *) echo "FAIL SOC_MODE must be development or laboratory: $MODE" >&2; exit 2 ;;
  esac
  export PYTHONPATH="$ROOT/src"
  echo "== Platform verification ($MODE)"
  if ! python3 -m soc verify-install --db "$DB" --mode "$MODE" \
      --config "$SOC_CONFIG"; then FAIL=1; fi
  echo "== Proxmox health"
  if ! python3 -m soc proxmox-health --config "$SOC_CONFIG"; then FAIL=1; fi
  echo "== Wazuh health"
  if ! python3 -m soc wazuh-health --config "$SOC_CONFIG"; then FAIL=1; fi
else
  echo "SKIP platform/Proxmox/Wazuh health (set SOC_CONFIG to the private lab config)"
fi

if [ "$FAIL" -eq 0 ]; then
  echo "Health check passed."
else
  echo "Health check FAILED - see above. A DOWN service is a failure, not a pass." >&2
fi
exit "$FAIL"
