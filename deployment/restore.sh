#!/usr/bin/env bash
# Restore a backup made by deployment/backup.sh.
# Usage: deployment/restore.sh <backup.tar.gz> [--apply]
# Default is a dry run that only lists the archive contents.
#
# Safety order: members are validated, the database snapshot is
# verified (manifest required) in staging, and only then is any
# live file touched. A corrupt snapshot, a missing manifest, or a
# raw database member (soc.db, *.db, WAL sidecars -- anything but
# the one verified soc-<stamp>.db snapshot at the archive root)
# refuses the restore with the live data directory untouched.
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
# links, device entries, duplicate names and raw database members
# are refused before anything is written.
python3 - "$ARCHIVE" <<'PY'
import re
import sys
import tarfile
from pathlib import PurePosixPath

names = []
seen = set()
snapshots = []
manifests = []
collector_snapshots = []
collector_manifests = []
with tarfile.open(sys.argv[1], "r:gz") as tf:
    for member in tf:
        path = PurePosixPath(member.name)
        if path.is_absolute() or ".." in path.parts:
            sys.exit(f"ERROR: unsafe path in archive: {member.name}")
        if member.issym() or member.islnk() or member.isdev():
            sys.exit(f"ERROR: link/device entry in archive: {member.name}")
        name = member.name
        while name.startswith("./"):
            name = name[2:]
        name = name.rstrip("/")
        if not name or name == ".":
            continue
        if name in seen:
            sys.exit(f"ERROR: duplicate entry in archive: {name}")
        seen.add(name)
        names.append(name)
        if member.isdir():
            continue
        if re.fullmatch(r"soc-[^/]+\.db", name):
            snapshots.append(name)
        elif re.fullmatch(r"soc-[^/]+\.db\.manifest\.json", name):
            manifests.append(name)
        elif re.fullmatch(
                r"collector-(evidence|reference)-[^/]+\.db", name):
            collector_snapshots.append(name)
        elif re.fullmatch(
                r"collector-(evidence|reference)-[^/]+"
                r"\.db\.manifest\.json", name):
            collector_manifests.append(name)
        elif name == "soc.pid":
            sys.exit("ERROR: archive contains soc.pid; refusing.")
        elif re.search(r"\.(db|sqlite|sqlite3)(-(wal|shm|journal))?$",
                       name) or ".db-" in name:
            sys.exit(
                "ERROR: raw database member in archive (only the "
                f"verified soc-<stamp>.db snapshot is allowed): {name}")
if len(snapshots) > 1:
    sys.exit("ERROR: archive has more than one database snapshot.")
if snapshots and manifests != [snapshots[0] + ".manifest.json"]:
    sys.exit(
        "ERROR: database snapshot has no matching manifest; "
        "refusing an unverifiable restore.")
if manifests and not snapshots:
    sys.exit("ERROR: archive has a snapshot manifest but no snapshot.")
if sorted(collector_manifests) != sorted(
        name + ".manifest.json" for name in collector_snapshots):
    sys.exit(
        "ERROR: collector snapshot has no matching manifest; "
        "refusing an unverifiable restore.")
kinds = [name.split("-")[1] for name in collector_snapshots]
if len(kinds) != len(set(kinds)):
    sys.exit("ERROR: archive has duplicate collector snapshots.")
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
# Stage outside the live data directory and verify the snapshot
# before copying anything over live state (soc.env included), so a
# bad archive cannot leave a half-restored, mixed directory.
STAGING="$(mktemp -d "${TMPDIR:-/tmp}/soc-restore-staging.XXXXXX")"
trap 'rm -rf "$STAGING"' EXIT
python3 - "$ARCHIVE" "$STAGING" <<'PY'
import sys, tarfile
with tarfile.open(sys.argv[1], "r:gz") as tf:
    tf.extractall(sys.argv[2], filter="data")
PY
SNAPSHOT=""
for candidate in "$STAGING"/soc-*.db; do
  [ -f "$candidate" ] || continue
  [ -z "$SNAPSHOT" ] || { echo "ERROR: archive has more than one database snapshot." >&2; exit 1; }
  SNAPSHOT="$candidate"
done
if [ -n "$SNAPSHOT" ]; then
  if ! PYTHONPATH="$ROOT/src" python3 -m soc verify-backup \
      "$SNAPSHOT" --require-manifest >/dev/null; then
    echo "ERROR: database snapshot failed verification; live data untouched." >&2
    exit 1
  fi
  mkdir -p "$STAGING/.db"
  mv "$SNAPSHOT" "$STAGING/.db/"
  mv "$SNAPSHOT.manifest.json" "$STAGING/.db/"
  SNAPSHOT="$STAGING/.db/$(basename "$SNAPSHOT")"
fi
# Collector snapshots: verify manifests and hash chains in
# staging before any live file is touched (QA defect D1).
COLLECTOR_STAGED=""
for candidate in "$STAGING"/collector-*.db; do
  [ -f "$candidate" ] || continue
  if ! PYTHONPATH="$ROOT/src" python3 -m soc verify-backup \
      "$candidate" --require-manifest >/dev/null; then
    echo "ERROR: collector snapshot failed verification; live data untouched." >&2
    exit 1
  fi
  mkdir -p "$STAGING/.db"
  mv "$candidate" "$STAGING/.db/"
  mv "$candidate.manifest.json" "$STAGING/.db/"
  COLLECTOR_STAGED="$COLLECTOR_STAGED $STAGING/.db/$(basename "$candidate")"
done
if [ -n "$COLLECTOR_STAGED" ]; then
  CHECK_DIR="$STAGING/.collector-check"
  mkdir -p "$CHECK_DIR"
  for staged in $COLLECTOR_STAGED; do
    case "$(basename "$staged")" in
      collector-evidence-*) TARGET="evidence_collector.sqlite3" ;;
      collector-reference-*) TARGET="reference_observations.sqlite3" ;;
      *) echo "ERROR: unknown collector snapshot: $staged" >&2; exit 1 ;;
    esac
    PYTHONPATH="$ROOT/src" python3 -m soc restore \
      --db "$CHECK_DIR/$TARGET" --in "$staged" >/dev/null
  done
  if ! PYTHONPATH="$ROOT/src" python3 - "$CHECK_DIR" <<'PYEOF'
import sys
from soc.evidence_collector import EvidenceCollector
collector = EvidenceCollector(sys.argv[1])
result = collector.verify_chain()
if not result.get("valid"):
    sys.exit(f"collector chain invalid: {result}")
ref = collector.verify_reference_chain(
    purpose="evaluation", actor="restore-check")
if not ref.get("valid"):
    sys.exit(f"reference chain invalid: {ref}")
PYEOF
  then
    echo "ERROR: collector chain verification failed; live data untouched." >&2
    exit 1
  fi
  rm -rf "$CHECK_DIR"
fi
mkdir -p "$DATA_DIR"
chmod 700 "$DATA_DIR" 2>/dev/null || true
cp -a "$STAGING/." "$DATA_DIR/"
rm -rf "$DATA_DIR/.db"
[ ! -f "$DATA_DIR/soc.env" ] || chmod 600 "$DATA_DIR/soc.env"
if [ -n "$SNAPSHOT" ]; then
  # restore_backup requires the manifest by default (strict path).
  PYTHONPATH="$ROOT/src" python3 -m soc restore \
    --db "$DATA_DIR/soc.db" --in "$SNAPSHOT" >/dev/null
  echo "Database restored from verified snapshot."
else
  echo "WARNING: archive has no database snapshot; existing soc.db left untouched." >&2
fi
if [ -n "$COLLECTOR_STAGED" ]; then
  mkdir -p "$DATA_DIR/evidence-collector"
  for staged in $COLLECTOR_STAGED; do
    case "$(basename "$staged")" in
      collector-evidence-*) TARGET="evidence_collector.sqlite3" ;;
      collector-reference-*) TARGET="reference_observations.sqlite3" ;;
    esac
    PYTHONPATH="$ROOT/src" python3 -m soc restore \
      --db "$DATA_DIR/evidence-collector/$TARGET" \
      --in "$staged" >/dev/null
  done
  echo "Evidence collector restored from verified snapshots (chains verified)."
fi
echo "Restored into $DATA_DIR. Verify with deployment/verify-install.sh, then start."
