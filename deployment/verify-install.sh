#!/usr/bin/env bash
# Verify a SOC Platform installation without changing anything.
# No eval and no sourcing of env files: a tampered env must not run code.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DATA_DIR="${SOC_DATA_DIR:-$HOME/.local/share/soc-platform}"
FAIL=0
ok() { echo "OK   $1"; }
bad() { echo "FAIL $1"; FAIL=1; }

if command -v python3 >/dev/null; then ok "python3 present"; else bad "python3 present"; fi
if python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,11) else 1)'; then
  ok "python >= 3.11"; else bad "python >= 3.11"; fi
if [ -d "$ROOT/src/soc" ]; then ok "backend package"; else bad "backend package"; fi
if [ -f "$ROOT/web/index.html" ] && [ -f "$ROOT/web/app.js" ] && [ -f "$ROOT/web/styles.css" ]; then
  ok "frontend files"; else bad "frontend files"; fi
if [ ! -f "$DATA_DIR/soc.env" ] || ! grep -q '{{' "$DATA_DIR/soc.env"; then
  ok "no placeholder in env file"; else bad "no placeholder in env file"; fi
if [ -d "$DATA_DIR" ]; then ok "data directory"; else bad "data directory"; fi
# Package tree (manifest.json at the root): the offline manifest is
# authoritative. A checksums.sha256 generated over the source
# checkout names files the package does not carry, so it must not
# fail an extracted tree. --dev here only means missing installer
# slots warn at install-check time; laboratory readiness still
# requires verify-offline-package.py without --dev.
if [ -f "$ROOT/manifest.json" ]; then
  if python3 "$ROOT/deployment/offline-package/verify-offline-package.py" \
      "$ROOT/manifest.json" --root "$ROOT" --package --dev; then
    ok "offline package manifest"; else bad "offline package manifest"; fi
elif [ -f "$ROOT/deployment/checksums.sha256" ]; then
  if (cd "$ROOT" && python3 deployment/verify-packages.py verify deployment/checksums.sha256); then
    ok "file checksums"; else bad "file checksums"; fi
else
  echo "SKIP file checksums (no manifest.json or deployment/checksums.sha256 yet)"
fi
if [ "$FAIL" -eq 0 ]; then echo "Verification passed."; else echo "Verification FAILED - see above." >&2; fi
exit "$FAIL"
