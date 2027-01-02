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
DONE=""
# The snapshot + manifest are staging for the archive, not a second
# backup: always remove them, and remove a partial archive on
# failure, so backups/ never accumulates duplicate databases.
cleanup() {
  if [ -n "$SNAPSHOT" ]; then
    rm -f "$DATA_DIR/backups/$SNAPSHOT" \
      "$DATA_DIR/backups/$SNAPSHOT.manifest.json"
  fi
  for staged in "$DATA_DIR/backups"/collector-*-"$STAMP".db \
      "$DATA_DIR/backups"/collector-*-"$STAMP".db.manifest.json; do
    [ -e "$staged" ] && rm -f "$staged"
  done
  [ -n "$DONE" ] || rm -f "$OUT"
}
trap cleanup EXIT
if [ -f "$DATA_DIR/soc.db" ]; then
  SNAPSHOT="soc-$STAMP.db"
  PYTHONPATH="$ROOT/src" python3 -m soc backup --db "$DATA_DIR/soc.db" \
    --out "$DATA_DIR/backups/$SNAPSHOT" >/dev/null
  echo "Database snapshot (with manifest) staged for the archive: $SNAPSHOT"
else
  echo "WARNING: no soc.db in $DATA_DIR; backup has no database." >&2
fi
# Collector stores are databases too: snapshot them the same
# verified way, never tar the live files (QA defect D1).
COLLECTOR_SNAPSHOTS=""
for pair in "evidence evidence_collector.sqlite3" \
    "reference reference_observations.sqlite3"; do
  set -- $pair
  if [ -f "$DATA_DIR/evidence-collector/$2" ]; then
    PYTHONPATH="$ROOT/src" python3 -m soc backup \
      --db "$DATA_DIR/evidence-collector/$2" \
      --out "$DATA_DIR/backups/collector-$1-$STAMP.db" >/dev/null
    COLLECTOR_SNAPSHOTS="$COLLECTOR_SNAPSHOTS collector-$1-$STAMP.db collector-$1-$STAMP.db.manifest.json"
    echo "Collector snapshot staged: collector-$1-$STAMP.db"
  fi
done
# The snapshot and its manifest go *inside* the archive (at its root)
# so restore.sh can put the database back; the live soc.db and its
# WAL sidecars stay out.
EXCLUDES="--exclude=./backups --exclude=./soc.pid \
  --exclude=./soc.db --exclude=./soc.db-wal --exclude=./soc.db-shm \
  --exclude=./soc.db-journal \
  --exclude=./evidence-collector/evidence_collector.sqlite3 \
  --exclude=./evidence-collector/evidence_collector.sqlite3-wal \
  --exclude=./evidence-collector/evidence_collector.sqlite3-shm \
  --exclude=./evidence-collector/reference_observations.sqlite3 \
  --exclude=./evidence-collector/reference_observations.sqlite3-wal \
  --exclude=./evidence-collector/reference_observations.sqlite3-shm"
STAGED=""
[ -n "$SNAPSHOT" ] && STAGED="$SNAPSHOT $SNAPSHOT.manifest.json"
STAGED="$STAGED $COLLECTOR_SNAPSHOTS"
if [ -n "$STAGED" ]; then
  # shellcheck disable=SC2086
  tar -czf "$OUT" -C "$DATA_DIR" $EXCLUDES . \
    -C "$DATA_DIR/backups" $STAGED
else
  # shellcheck disable=SC2086
  tar -czf "$OUT" -C "$DATA_DIR" $EXCLUDES .
fi
chmod 600 "$OUT"
DONE=1
echo "Backup written: $OUT"
echo "Store a copy offline. Backups may contain lab records and secrets - never commit them."
