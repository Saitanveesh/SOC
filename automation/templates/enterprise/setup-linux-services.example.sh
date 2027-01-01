#!/usr/bin/env bash
# Linux services preparation for the SOC training range.
# Dry-run by default: prints checks and the planned services only.
# Apply mode is an instructor-supervised lab step using the offline
# package repository; this script downloads nothing.
set -euo pipefail

APPLY=0
if [ "${1:-}" = "--apply" ]; then APPLY=1; fi
MEDIA_SHA256="CONFIGURE"
SERVICES="openssh-server nginx auditd"

echo "SOC enterprise template: Linux services"
if [ "$APPLY" = "1" ]; then echo "Mode: APPLY"; else echo "Mode: DRY-RUN (no changes)"; fi
echo "Planned services: $SERVICES"
echo "Checklist: internal DNS only (no external forwarders),"
echo "  auth/web logs forwarded to Wazuh, auditd rules loaded,"
echo "  clean snapshot before exercises, no internet route."
if command -v lsb_release >/dev/null 2>&1; then lsb_release -d || true; fi

if [ "$APPLY" = "0" ]; then
  echo "Dry-run only. Re-run with --apply in the lab to proceed."
  exit 0
fi
if [ "$MEDIA_SHA256" = "CONFIGURE" ]; then
  echo "ERROR: fill the official media SHA-256 (CONFIGURE) before Apply mode." >&2
  exit 1
fi
if [ "$(id -u)" != "0" ]; then
  echo "ERROR: Apply mode needs root (sudo) in the lab." >&2
  exit 1
fi
echo "Install from the offline package repository only, for example:"
echo "  apt-get install --no-download $SERVICES"
echo "Then apply the recorded SSH/web/auditd configuration and verify"
echo "log delivery to the monitor before any exercise."
