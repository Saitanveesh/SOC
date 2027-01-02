#!/usr/bin/env bash
# Back up the SOC Platform data directory (database + local env) to a
# timestamped .tar.gz under $SOC_DATA_DIR/backups. Keep backups outside Git.
# The archive contains soc.env (which may hold secret values) and a
# verified database snapshot, so it is created owner-only (0600).
set -eu
umask 077
DATA_DIR="${SOC_DATA_DIR:-$HOME/.local/share/soc-platform}"
[ -d "$DATA_DIR" ] || { echo "Data directory not found: $DATA_DIR" >&2; exit 1; }
mkdir -p "$DATA_DIR/backups"
chmod 700 "$DATA_DIR/backups" 2>/dev/null || true
STAMP="$(date +%Y%m%d-%H%M%S)-$$"
OUT="$DATA_DIR/backups/soc-backup-$STAMP.tar.gz"
[ ! -e "$OUT" ] || { echo "Backup already exists: $OUT" >&2; exit 1; }
# WAL-safe database snapshot first (never tar a live WAL database).
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SNAPSHOT=""
if [ -f "$DATA_DIR/soc.db" ]; then
  SNAPSHOT="soc-$STAMP.db"
  PYTHONPATH="$ROOT/src" python3 -m soc backup --db "$DATA_DIR/soc.db" \
    --out "$DATA_DIR/backups/$SNAPSHOT" >/dev/null
  echo "Database snapshot (with manifest): $DATA_DIR/backups/$SNAPSHOT"
else
  echo "WARNING: no soc.db in $DATA_DIR; backup has no database." >&2
fi
# The snapshot and its manifest go *inside* the archive (at its root)
# so restore.sh can put the database back; the live soc.db and its
# WAL sidecars stay out.
if [ -n "$SNAPSHOT" ]; then
  tar -czf "$OUT" -C "$DATA_DIR" --exclude=./backups --exclude=./soc.pid \
    --exclude=./soc.db --exclude=./soc.db-wal --exclude=./soc.db-shm \
    --exclude=./soc.db-journal . \
    -C "$DATA_DIR/backups" "$SNAPSHOT" "$SNAPSHOT.manifest.json"
else
  tar -czf "$OUT" -C "$DATA_DIR" --exclude=./backups --exclude=./soc.pid \
    --exclude=./soc.db --exclude=./soc.db-wal --exclude=./soc.db-shm \
    --exclude=./soc.db-journal .
fi
chmod 600 "$OUT"
echo "Backup written: $OUT"
echo "Store a copy offline. Backups may contain lab records and secrets - never commit them."
