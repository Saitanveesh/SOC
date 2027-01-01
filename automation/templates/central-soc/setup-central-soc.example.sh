#!/usr/bin/env bash
# TEMPLATE - central SOC (monitor role) setup plan.
# Do not run on lab hardware until the project lead and faculty
# approve the filled-in values and the hardware survey
# (docs/infrastructure.md) is complete.
#
# Dry-run is the default: the script only prints what it would do.
# Nothing is downloaded. Packages must come from the local offline
# repository named below, prepared by the approved process.
#
# Usage:
#   ./setup-central-soc.example.sh            # dry-run, prints plan
#   ./setup-central-soc.example.sh --apply    # only after approval
set -euo pipefail

APPLY=0
if [[ "${1:-}" == "--apply" ]]; then
    APPLY=1
elif [[ $# -gt 0 ]]; then
    echo "usage: $0 [--apply]" >&2
    exit 2
fi

# ---- Fill these in locally. Never commit real values. -------------
OFFLINE_REPO="REPLACE-ME"        # local package repository path/URL
CAPTURE_INTERFACE="REPLACE-ME"   # passive mirror/SPAN interface
SOC_DATA_DIR="/var/lib/soc"      # event store + evidence staging
SOC_USER="soc-monitor"           # service account (no login shell)
# Passwords are never written here. The Wazuh dashboard/indexer
# admin password is supplied at install time from the local secret
# store, for example:  SOC_ADMIN_PASSWORD="$(cat /root/.soc-admin)"
# -------------------------------------------------------------------

step() {
    if [[ "$APPLY" == "1" ]]; then
        echo "[apply] $*"
    else
        echo "[dry-run] would: $*"
    fi
}

run() {
    step "$*"
    if [[ "$APPLY" == "1" ]]; then
        "$@"
    fi
}

if [[ "$APPLY" == "1" ]]; then
    if [[ "$OFFLINE_REPO" == "REPLACE-ME" || "$CAPTURE_INTERFACE" == "REPLACE-ME" ]]; then
        echo "Placeholder values are still set. Fill them in locally first." >&2
        exit 1
    fi
    if [[ "$(id -u)" != "0" ]]; then
        echo "Re-run with sudo to apply." >&2
        exit 1
    fi
fi

# Checks that are safe in both modes.
echo "OS: $(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-unknown}")"
echo "Kernel: $(uname -r)"
if command -v apt-get >/dev/null 2>&1; then
    echo "Package manager: apt-get (offline repo: $OFFLINE_REPO)"
elif command -v dnf >/dev/null 2>&1; then
    echo "Package manager: dnf (offline repo: $OFFLINE_REPO)"
else
    echo "WARNING: no apt-get or dnf found; confirm the monitor OS choice"
fi
if ip link show "$CAPTURE_INTERFACE" >/dev/null 2>&1; then
    echo "Capture interface present: $CAPTURE_INTERFACE"
else
    echo "Capture interface not present (yet): $CAPTURE_INTERFACE"
fi

# 1. Service account and directories. The event store and staged
#    evidence stay private to this account.
run useradd --system --no-create-home --shell /usr/sbin/nologin "$SOC_USER"
run install -d -o "$SOC_USER" -g "$SOC_USER" -m 0750 "$SOC_DATA_DIR"
run install -d -o "$SOC_USER" -g "$SOC_USER" -m 0750 "$SOC_DATA_DIR/events"
run install -d -o "$SOC_USER" -g "$SOC_USER" -m 0750 "$SOC_DATA_DIR/evidence"

# 2. Wazuh manager + indexer + dashboard (versions pinned in the
#    offline repository manifest; see ../offline/). Exact package
#    names are confirmed after the hardware survey.
step "install Wazuh manager, indexer and dashboard from $OFFLINE_REPO"
step "set indexer/dashboard admin password from the local secret store"
step "enable and start wazuh-manager, wazuh-indexer, wazuh-dashboard"

# 3. Suricata in passive IDS mode on the mirror interface.
#    Detection only: no inline blocking in the pilot.
step "install Suricata from $OFFLINE_REPO"
step "configure capture on $CAPTURE_INTERFACE (promiscuous, no IP address)"
step "ship Suricata EVE JSON into Wazuh (see ../suricata/ and ../wazuh/)"
step "enable and start suricata"

# 4. Zeek is a later phase, only if CPU/storage allow it.
step "Zeek: skipped in pilot (later phase, see ../zeek/)"

# 5. Firewall rule PLAN (printed, not executed, even with --apply:
#    the real ruleset is approved with the network design first).
cat <<'PLAN'
Firewall plan (approved traffic matrix, docs/diagrams.md):
  allow  victim        -> monitor        Wazuh agent log delivery
  allow  blue team     -> monitor        dashboard (analyst accounts)
  allow  administrator -> management     setup and recovery only
  deny   exercise network -> internet / campus network (no route)
  deny   everything else by default; log denied traffic
PLAN

# 6. Internal time source so every log timestamp agrees.
step "configure internal NTP source for all roles (no external NTP)"

echo
echo "Manual steps still required:"
echo " - Verify mirror/SPAN copy reaches the capture interface (T04)"
echo " - Verify a known harmless event reaches the dashboard (T05/T06)"
echo " - Confirm no route to internet or campus network (T02)"
echo " - Record versions and checksums in the offline manifest"

if [[ "$APPLY" == "0" ]]; then
    echo
    echo "Dry-run only. Nothing was changed."
fi
