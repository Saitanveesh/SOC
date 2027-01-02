#!/usr/bin/env bash
# Restore a backup made by deployment/backup.sh.
# Usage: deployment/restore.sh <backup.tar.gz> [--apply]
# Default is a dry run that only lists the archive contents.
set -eu
umask 077
ARCHIVE="${1:-}"
MODE="${2:-check}"
[ -n "$ARCHIVE" ] && [ -f "$ARCHIVE" ] || { echo "Usage: $0 <backup.tar.gz> [--apply]" >&2; exit 2; }
case "$MODE" in check|--apply) ;; *) echo "Usage: $0 <backup.tar.gz> [--apply]" >&2; exit 2;; esac
DATA_DIR="${SOC_DATA_DIR:-$HOME/.local/share/soc-platform}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
echo "Archive: $ARCHIVE"
echo "Target data directory: $DATA_DIR"
# List and validate members with Python: absolute paths, "..",
# links and device entries are refused before anything is written.
python3 - "$ARCHIVE" <<'PY'
import sys, tarfile
from pathlib import PurePosixPath
names = []
with tarfile.open(sys.argv[1], "r:gz") as tf:
    for member in tf:
        path = PurePosixPath(member.name)
        if path.is_absolute() or ".." in path.parts:
            sys.exit(f"ERROR: unsafe path in archive: {member.name}")
        if member.issym() or member.islnk() or member.isdev():
            sys.exit(f"ERROR: link/device entry in archive: {member.name}")
        names.append(member.name)
for name in names[:50]:
    print(name)
if len(names) > 50:
    print(f"... and {len(names) - 50} more")
PY
if [ "$MODE" != "--apply" ]; then
  echo "Dry run only. Stop the server, then re-run with --apply to restore."
  exit 0
fi
# Refuse while the SOC server runs. A stale pid file whose pid was
# reused by another program must not block (or be killed).
if [ -f "$DATA_DIR/soc.pid" ]; then
  PID="$(cat "$DATA_DIR/soc.pid")"
  case "$PID" in ''|*[!0-9]*) PID="";; esac
  if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
    if [ ! -r "/proc/$PID/cmdline" ] || tr '\0' ' ' < "/proc/$PID/cmdline" | grep -Eq '(^| )-m soc serve( |$)'; then
      echo "ERROR: server is running. Run deployment/stop.sh first." >&2; exit 1
    fi
  fi
fi
mkdir -p "$DATA_DIR"
chmod 700 "$DATA_DIR" 2>/dev/null || true
STAGING="$(mktemp -d "$DATA_DIR/.restore-staging.XXXXXX")"
trap 'rm -rf "$STAGING"' EXIT
python3 - "$ARCHIVE" "$STAGING" <<'PY'
import sys, tarfile
with tarfile.open(sys.argv[1], "r:gz") as tf:
    tf.extractall(sys.argv[2], filter="data")
PY
# Database snapshot (soc-<stamp>.db + manifest at archive root) is
# restored through the verified restore path, not a raw copy.
SNAPSHOT=""
for candidate in "$STAGING"/soc-*.db; do
  [ -f "$candidate" ] || continue
  [ -z "$SNAPSHOT" ] || { echo "ERROR: archive has more than one database snapshot." >&2; exit 1; }
  SNAPSHOT="$candidate"
done
if [ -n "$SNAPSHOT" ]; then
  mkdir -p "$STAGING/.db"
  mv "$SNAPSHOT" "$STAGING/.db/"
  [ ! -f "$SNAPSHOT.manifest.json" ] || mv "$SNAPSHOT.manifest.json" "$STAGING/.db/"
  SNAPSHOT="$STAGING/.db/$(basename "$SNAPSHOT")"
fi
rm -f "$STAGING/soc.pid"
cp -a "$STAGING/." "$DATA_DIR/"
rm -rf "$DATA_DIR/.db"
[ ! -f "$DATA_DIR/soc.env" ] || chmod 600 "$DATA_DIR/soc.env"
if [ -n "$SNAPSHOT" ]; then
  PYTHONPATH="$ROOT/src" python3 -m soc restore \
    --db "$DATA_DIR/soc.db" --in "$SNAPSHOT" >/dev/null
  echo "Database restored from verified snapshot."
else
  echo "WARNING: archive has no database snapshot; existing soc.db left untouched." >&2
fi
echo "Restored into $DATA_DIR. Verify with deployment/verify-install.sh, then start."
