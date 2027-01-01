#!/usr/bin/env bash
# Back up the SOC Platform data directory (database + local env) to a
# timestamped .tar.gz under $SOC_DATA_DIR/backups. Keep backups outside Git.
set -eu
DATA_DIR="${SOC_DATA_DIR:-$HOME/.local/share/soc-platform}"
[ -d "$DATA_DIR" ] || { echo "Data directory not found: $DATA_DIR" >&2; exit 1; }
mkdir -p "$DATA_DIR/backups"
STAMP="$(date +%Y%m%d-%H%M%S)"
OUT="$DATA_DIR/backups/soc-backup-$STAMP.tar.gz"
# WAL-safe database snapshot first (never tar a live WAL database).
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [ -f "$DATA_DIR/soc.db" ]; then
  PYTHONPATH="$ROOT/src" python3 -m soc backup --db "$DATA_DIR/soc.db" \
    --out "$DATA_DIR/backups/soc-$STAMP.db"
  echo "Database backup (with manifest) written under $DATA_DIR/backups"
fi
tar -czf "$OUT" -C "$DATA_DIR" --exclude=backups --exclude=soc.pid \
  --exclude=soc.db --exclude=soc.db-wal --exclude=soc.db-shm .
echo "Backup written: $OUT"
echo "Store a copy offline. Backups may contain lab records - never commit them."
