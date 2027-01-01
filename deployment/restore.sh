#!/usr/bin/env bash
# Restore a backup made by deployment/backup.sh.
# Usage: deployment/restore.sh <backup.tar.gz> [--apply]
# Default is a dry run that only lists the archive contents.
set -eu
ARCHIVE="${1:-}"
MODE="${2:-check}"
[ -n "$ARCHIVE" ] && [ -f "$ARCHIVE" ] || { echo "Usage: $0 <backup.tar.gz> [--apply]" >&2; exit 2; }
DATA_DIR="${SOC_DATA_DIR:-$HOME/.local/share/soc-platform}"
echo "Archive: $ARCHIVE"
echo "Target data directory: $DATA_DIR"
tar -tzf "$ARCHIVE" | head -50
if [ "$MODE" != "--apply" ]; then
  echo "Dry run only. Stop the server, then re-run with --apply to restore."
  exit 0
fi
if [ -f "$DATA_DIR/soc.pid" ] && kill -0 "$(cat "$DATA_DIR/soc.pid")" 2>/dev/null; then
  echo "ERROR: server is running. Run deployment/stop.sh first." >&2; exit 1
fi
if tar -tzf "$ARCHIVE" | grep -Eq '(^/|(^|/)\.\.(/|$))'; then
  echo "ERROR: archive contains unsafe paths; refusing to restore." >&2
  exit 1
fi
mkdir -p "$DATA_DIR"
tar -xzf "$ARCHIVE" -C "$DATA_DIR"
echo "Restored into $DATA_DIR. Verify with deployment/verify-install.sh, then start."
