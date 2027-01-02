#!/usr/bin/env bash
# SOC Platform installer for Linux. Offline: downloads nothing, installs no
# packages. Default is check / dry-run; pass --apply to create local files.
# Usage: deployment/install-linux.sh [--check|--apply] [--data-dir DIR]
set -eu
umask 077
MODE="check"
DATA_DIR="${SOC_DATA_DIR:-$HOME/.local/share/soc-platform}"
for arg in "$@"; do
  case "$arg" in
    --check) MODE="check" ;;
    --apply) MODE="apply" ;;
    --data-dir=*) DATA_DIR="${arg#--data-dir=}" ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
echo "SOC Platform install (Linux) — mode: $MODE"
echo "Repository: $ROOT"
echo "Data directory: $DATA_DIR"

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 not found. Install Python 3.11+ from your offline media first." >&2
  exit 1
fi
python3 - <<'PY'
import sys
print("Python:", sys.version.split()[0])
if sys.version_info < (3, 11):
    sys.exit("ERROR: Python 3.11 or newer is required.")
PY
for f in src/soc web/index.html web/app.js web/styles.css; do
  if [ -e "$ROOT/$f" ]; then echo "found: $f"; else echo "MISSING: $f" >&2; exit 1; fi
done
echo "Dependencies: Python standard library only (see package-manifest.txt). Nothing to download."

if [ "$MODE" = "check" ]; then
  echo "Dry run only. Re-run with --apply to create the data directory, local env file and database."
  exit 0
fi

mkdir -p "$DATA_DIR" "$DATA_DIR/backups" "$DATA_DIR/logs"
chmod 700 "$DATA_DIR" "$DATA_DIR/backups" "$DATA_DIR/logs" 2>/dev/null || true
if [ ! -f "$DATA_DIR/soc.env" ]; then
  # Python replacement, not sed: a data dir containing |, & or a
  # backslash must land in the env file literally.
  SOC_DATA_DIR_VALUE="$DATA_DIR" python3 - "$ROOT/deployment/env.example" "$DATA_DIR/soc.env" <<'PY'
import os, sys
from pathlib import Path
text = Path(sys.argv[1]).read_text(encoding="utf-8")
Path(sys.argv[2]).write_text(
    text.replace("{{SOC_DATA_DIR}}", os.environ["SOC_DATA_DIR_VALUE"]),
    encoding="utf-8")
PY
  chmod 600 "$DATA_DIR/soc.env"
  echo "Wrote $DATA_DIR/soc.env (edit before first start; contains no secrets by default)."
else
  echo "Keeping existing $DATA_DIR/soc.env"
fi
echo "Initialising database (init-db)..."
PYTHONPATH="$ROOT/src" python3 -m soc init-db --db "$DATA_DIR/soc.db"
echo "Done. Next: create the admin account and start the server — see docs/deployment.md."
echo "  PYTHONPATH=src python3 -m soc create-user --db $DATA_DIR/soc.db --username admin --role admin"
echo "  deployment/start.sh"
