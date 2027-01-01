#!/usr/bin/env bash
# Verify a SOC Platform installation without changing anything.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DATA_DIR="${SOC_DATA_DIR:-$HOME/.local/share/soc-platform}"
FAIL=0
check() { if eval "$2"; then echo "OK   $1"; else echo "FAIL $1"; FAIL=1; fi; }
check "python3 present" "command -v python3 >/dev/null"
check "python >= 3.11" "python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,11) else 1)'"
check "backend package" "[ -d '$ROOT/src/soc' ]"
check "frontend files" "[ -f '$ROOT/web/index.html' ] && [ -f '$ROOT/web/app.js' ] && [ -f '$ROOT/web/styles.css' ]"
check "no placeholder in env file" "[ ! -f '$DATA_DIR/soc.env' ] || ! grep -q '{{' '$DATA_DIR/soc.env'"
check "data directory" "[ -d '$DATA_DIR' ]"
if [ -f "$ROOT/deployment/checksums.sha256" ]; then
  check "file checksums" "(cd '$ROOT' && python3 deployment/verify-packages.py verify deployment/checksums.sha256)"
else
  echo "SKIP file checksums (deployment/checksums.sha256 not generated yet)"
fi
"$ROOT/deployment/status.sh" || true
if [ "$FAIL" -eq 0 ]; then echo "Verification passed."; else echo "Verification FAILED - see above." >&2; fi
exit "$FAIL"
