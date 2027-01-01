#!/usr/bin/env bash
# TEMPLATE - fictional employee workstation setup (Ubuntu).
# Do not run on lab hardware until the project lead and faculty
# approve the filled-in values.
#
# Dry-run is the default: the script only prints the plan and runs
# safe checks. With --apply it creates the synthetic document
# folders and a labelled fictional readme only. It downloads
# nothing, creates no user accounts, and installs no applications.
# Fictional accounts and approved applications are manual,
# instructor-led steps printed at the end.
#
# Usage:
#   ./setup-workstation-ubuntu.example.sh                 # dry-run
#   ./setup-workstation-ubuntu.example.sh --apply --target DIR
set -euo pipefail

APPLY=0
TARGET_ROOT="CONFIGURE"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --apply) APPLY=1; shift ;;
        --target) TARGET_ROOT="${2:-}"; shift 2 ;;
        --target=*) TARGET_ROOT="${1#--target=}"; shift ;;
        *) echo "usage: $0 [--apply] [--target DIR]" >&2; exit 2 ;;
    esac
done

# Folders from employee-template.json (synthetic_document_folders).
FOLDERS=(
    "Documents/Training"
    "Documents/Finance-Examples"
    "Documents/Operations-Examples"
    "Desktop/Training-Shortcuts"
)
# Fictional people from employee-template.json. Printed only:
# the instructor creates these local accounts by hand.
FICTIONAL_USERS=(
    "aisha.example (Finance assistant, Finance)"
    "rohan.example (Support technician, IT Support)"
    "meera.example (Team lead, Operations)"
)

step() {
    if [[ "$APPLY" == "1" ]]; then
        echo "[apply] $*"
    else
        echo "[dry-run] would: $*"
    fi
}

if [[ "$APPLY" == "1" && ( "$TARGET_ROOT" == "CONFIGURE" || -z "$TARGET_ROOT" ) ]]; then
    echo "Target folder is still CONFIGURE. Pass --target DIR with the approved workstation folder." >&2
    exit 1
fi

# Checks that are safe in both modes.
echo "OS: $(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-unknown}")"
echo "Target folder: $TARGET_ROOT"
if [[ "$TARGET_ROOT" != "CONFIGURE" && -d "$TARGET_ROOT" ]]; then
    echo "Target folder already exists; existing documents are kept."
fi

for folder in "${FOLDERS[@]}"; do
    step "create folder $TARGET_ROOT/$folder"
    if [[ "$APPLY" == "1" ]]; then
        mkdir -p "$TARGET_ROOT/$folder"
    fi
done

README_PATH="$TARGET_ROOT/Documents/Training/README-TRAINING.txt"
step "write labelled training readme $README_PATH (only if absent)"
if [[ "$APPLY" == "1" && ! -f "$README_PATH" ]]; then
    cat > "$README_PATH" <<'EOF'
FICTIONAL TRAINING DOCUMENT - invented data, not real.

All documents in these folders are invented for security training
exercises. Never copy real personal or college documents onto this
machine. For the full document set run, from the repository copy:
  python3 generate-synthetic-documents.py <target-folder>
EOF
fi

echo
echo "Manual steps for the instructor (this script does not do them):"
for user in "${FICTIONAL_USERS[@]}"; do
    echo " - Create fictional local account by hand: $user"
    echo "   Set its password at build time; never write it in a file or Git."
done
echo " - Install approved applications only from the verified offline package"
echo "   (installer names and checksums: employee-template.json CONFIGURE slots)."
echo " - Set the browser homepage to the internal training page; no external sites."
echo " - Confirm auditd and the Wazuh agent are sending events to the monitor."
echo " - Take the training-baseline snapshot and test restore."

if [[ "$APPLY" == "0" ]]; then
    echo
    echo "Dry-run only. Nothing was changed."
fi
