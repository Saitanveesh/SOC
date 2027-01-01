"""Load and validate VM profiles, the workstation template and packs.

These are planning templates for the physical laboratory. Nothing
here creates a virtual machine, touches a hypervisor or runs an
exercise. Profiles describe a machine that an administrator builds
later from official licensed media, after the hardware survey and
faculty approval.

Rules enforced here, in plain English:

- VM resources stay inside sane planning ranges.
- Official media is either a ``CONFIGURE`` placeholder or a real
  SHA-256 checksum (64 hex characters). No product key, licence key
  or similar field may appear anywhere in a profile.
- A VM sits on the exercise, management or soc network segment.
- Host sharing and external network access must both be off.
- Workstation people are fictional, with ``.example`` addresses.
- Exercise packs are non-destructive and carry every required
  section, in order.

Validation returns a list of error messages, one per problem, so a
person can fix them all in one pass. Loaders raise ``ValueError``
with those messages joined when a file is not usable.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

NETWORK_SEGMENTS = ("exercise", "management", "soc")
FIRMWARE_TYPES = ("uefi", "bios")
VM_ROLES = ("victim", "monitor", "blue_team", "attacker")
GUEST_AGENTS = ("sysmon", "wazuh-agent", "auditd")
REQUIRED_SNAPSHOTS = ("clean-install", "training-baseline")

# Same planning bounds as soc.vm: sanity limits for records, not a
# claim about lab hardware.
RESOURCE_RANGES = {
    "cpu": (1, 16),
    "memory_mb": (512, 65_536),
    "disk_gb": (5, 500),
}

REQUIRED_PACK_SECTIONS = (
    "Objective",
    "Preconditions",
    "Snapshot",
    "Instructor approval",
    "Steps",
    "Expected evidence",
    "Investigation",
    "Remediation",
    "Retest",
    "Cleanup/restore",
    "Stop conditions",
)

_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
_PROFILE_ID = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")
# A licence key shape such as ABCDE-12345-FGHIJ-67890-KLMNO.
_KEY_VALUE = re.compile(r"\b[A-Za-z0-9]{5}(?:-[A-Za-z0-9]{5}){4}\b")
_FORBIDDEN_KEY_PARTS = (
    "productkey",
    "product_key",
    "licencekey",
    "licence_key",
    "licensekey",
    "license_key",
    "activationkey",
    "activation_key",
    "serialkey",
    "serial_key",
)


def _is_configure(value: Any) -> bool:
    return isinstance(value, str) and value.strip() == "CONFIGURE"


def _check_sha256(value: Any, label: str, errors: list[str]) -> None:
    if _is_configure(value):
        return
    if not isinstance(value, str) or not _SHA256.match(value.strip()):
        errors.append(
            f"{label} must be CONFIGURE or a SHA-256 checksum "
            "(64 hex characters)."
        )


def _scan_for_keys(value: Any, where: str, errors: list[str],
                   extra_parts: tuple[str, ...] = ()) -> None:
    """Reject product-key-like fields and key-shaped values."""
    if isinstance(value, dict):
        for key, item in value.items():
            normalised = str(key).lower().replace("-", "_")
            if any(part in normalised
                   for part in _FORBIDDEN_KEY_PARTS + extra_parts):
                errors.append(
                    f"{where}.{key} looks like a product key or secret "
                    "field. Keys are never stored in this repository; "
                    "the administrator activates the licence locally."
                )
            _scan_for_keys(item, f"{where}.{key}", errors, extra_parts)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _scan_for_keys(item, f"{where}[{index}]", errors, extra_parts)
    elif isinstance(value, str) and _KEY_VALUE.search(value):
        errors.append(
            f"{where} looks like a licence key value. Keys are never "
            "stored in this repository."
        )


def _require_text(data: dict, field: str, label: str,
                  errors: list[str]) -> str:
    value = data.get(field)
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{label} needs a non-empty {field}.")
        return ""
    return value.strip()


# ---------------------------------------------------------------- VM


def validate_vm_profile(profile: Any) -> list[str]:
    """Return plain-English problems with one VM profile dict."""
    errors: list[str] = []
    if not isinstance(profile, dict):
        return ["A VM profile must be a JSON object."]

    profile_id = _require_text(profile, "profile_id", "The profile", errors)
    if profile_id and not _PROFILE_ID.match(profile_id):
        errors.append(
            "profile_id must use lower-case letters, numbers and "
            "hyphens, for example windows11-victim."
        )
    _require_text(profile, "os", "The profile", errors)

    role = profile.get("role")
    if role not in VM_ROLES:
        errors.append(
            "role must be one of: " + ", ".join(VM_ROLES) + "."
        )

    # Accept cpu or cpu_cores; committed profiles carry both, equal.
    cpu = profile.get("cpu", profile.get("cpu_cores"))
    cpu_cores = profile.get("cpu_cores", profile.get("cpu"))
    if cpu != cpu_cores:
        errors.append("cpu and cpu_cores must agree when both are given.")
    resources = {
        "cpu": cpu,
        "memory_mb": profile.get("memory_mb"),
        "disk_gb": profile.get("disk_gb"),
    }
    for field, (low, high) in RESOURCE_RANGES.items():
        value = resources[field]
        if isinstance(value, bool) or not isinstance(value, int):
            errors.append(f"{field} must be a whole number.")
        elif not low <= value <= high:
            errors.append(
                f"{field} must be between {low} and {high} "
                f"(got {value})."
            )

    if profile.get("firmware") not in FIRMWARE_TYPES:
        errors.append(
            "firmware must be one of: " + ", ".join(FIRMWARE_TYPES) + "."
        )
    if profile.get("network_segment") not in NETWORK_SEGMENTS:
        errors.append(
            "network_segment must be one of: "
            + ", ".join(NETWORK_SEGMENTS) + "."
        )

    media = profile.get("official_media")
    if not isinstance(media, dict):
        errors.append(
            "official_media must be an object with source, filename "
            "and sha256."
        )
    else:
        for field in ("source", "filename"):
            _require_text(media, field, "official_media", errors)
        filename = media.get("filename")
        if isinstance(filename, str) and (
            "/" in filename or "\\" in filename or ".." in filename
        ):
            errors.append(
                "official_media.filename must be a plain file name, "
                "not a path."
            )
        _check_sha256(media.get("sha256"), "official_media.sha256", errors)

    _require_text(profile, "licence_note", "The profile", errors)

    agents = profile.get("guest_agents")
    if not isinstance(agents, list) or not agents:
        errors.append("guest_agents must be a non-empty list.")
    else:
        for agent in agents:
            if agent not in GUEST_AGENTS:
                errors.append(
                    f"guest agent {agent!r} is not one of: "
                    + ", ".join(GUEST_AGENTS) + "."
                )
        if "wazuh-agent" not in agents:
            errors.append(
                "guest_agents must include wazuh-agent so the "
                "monitor can see this machine."
            )

    snapshots = profile.get("snapshot_plan")
    if not isinstance(snapshots, list) or not snapshots:
        errors.append("snapshot_plan must be a non-empty list.")
    else:
        for required in REQUIRED_SNAPSHOTS:
            if required not in snapshots:
                errors.append(
                    f"snapshot_plan must include {required!r}."
                )

    isolation = profile.get("isolation")
    if not isinstance(isolation, dict):
        errors.append(
            "isolation must be an object with host_sharing and "
            "external_network."
        )
    else:
        if isolation.get("host_sharing") is not False:
            errors.append(
                "isolation.host_sharing must be false: no host "
                "folders, clipboard or drag-and-drop sharing."
            )
        if isolation.get("external_network") is not False:
            errors.append(
                "isolation.external_network must be false: the "
                "exercise network has no internet or campus route."
            )

    applications = profile.get("applications")
    if not isinstance(applications, list):
        errors.append("applications must be a list (placeholders are fine).")
    else:
        for index, app in enumerate(applications):
            label = f"applications[{index}]"
            if isinstance(app, str):
                if not app.strip():
                    errors.append(f"{label} must not be empty.")
            elif isinstance(app, dict):
                _require_text(app, "name", label, errors)
                if "sha256" in app:
                    _check_sha256(app.get("sha256"),
                                  f"{label}.sha256", errors)
            else:
                errors.append(
                    f"{label} must be a name or an object with a name."
                )

    _scan_for_keys(profile, "profile", errors)
    return errors


def load_vm_profiles(directory: str | Path) -> list[dict]:
    """Load every ``*.json`` VM profile in a directory, sorted.

    Each returned profile gains a ``source_file`` name. Raises
    ``ValueError`` listing every problem found.
    """
    folder = Path(directory)
    if not folder.is_dir():
        raise ValueError(f"VM profile folder not found: {folder}")
    profiles: list[dict] = []
    problems: list[str] = []
    seen: set[str] = set()
    for path in sorted(folder.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            problems.append(f"{path.name}: cannot read JSON ({exc}).")
            continue
        for error in validate_vm_profile(data):
            problems.append(f"{path.name}: {error}")
        if isinstance(data, dict):
            profile_id = data.get("profile_id")
            if profile_id in seen:
                problems.append(
                    f"{path.name}: duplicate profile_id {profile_id!r}."
                )
            seen.add(profile_id)
            record = dict(data)
            record["source_file"] = path.name
            profiles.append(record)
    if not profiles and not problems:
        problems.append(f"No VM profiles found in {folder}.")
    if problems:
        raise ValueError("\n".join(problems))
    return profiles


# --------------------------------------------------------- workstation


def validate_workstation(template: Any) -> list[str]:
    """Return plain-English problems with a workstation template."""
    errors: list[str] = []
    if not isinstance(template, dict):
        return ["A workstation template must be a JSON object."]

    users = template.get("fictional_users")
    if not isinstance(users, list) or not users:
        errors.append("fictional_users must be a non-empty list.")
    else:
        seen: set[str] = set()
        for index, user in enumerate(users):
            label = f"fictional_users[{index}]"
            if not isinstance(user, dict):
                errors.append(f"{label} must be an object.")
                continue
            username = _require_text(user, "username", label, errors)
            if username in seen:
                errors.append(f"Duplicate fictional user {username!r}.")
            seen.add(username)
            _require_text(user, "display_name", label, errors)
            _require_text(user, "role", label, errors)
            _require_text(user, "department", label, errors)
            if user.get("fictional") is not True:
                errors.append(
                    f"{label} must set fictional to true. Only "
                    "invented people belong in the laboratory."
                )
            email = user.get("email")
            if email is not None:
                if not isinstance(email, str) or not email.endswith(
                    ".example"
                ):
                    errors.append(
                        f"{label}.email must use a .example domain "
                        "so it can never be a real address."
                    )

    apps = template.get("approved_applications")
    if not isinstance(apps, list) or not apps:
        errors.append("approved_applications must be a non-empty list.")
    else:
        for index, app in enumerate(apps):
            label = f"approved_applications[{index}]"
            if not isinstance(app, dict):
                errors.append(f"{label} must be an object.")
                continue
            _require_text(app, "name", label, errors)
            _require_text(app, "installer_filename", label, errors)
            _check_sha256(app.get("sha256"), f"{label}.sha256", errors)

    for field in ("browser_settings", "desktop_settings"):
        if not isinstance(template.get(field), dict):
            errors.append(f"{field} must be an object of settings.")

    folders = template.get("synthetic_document_folders")
    if not isinstance(folders, list) or not folders:
        errors.append(
            "synthetic_document_folders must be a non-empty list."
        )
    else:
        for folder in folders:
            if not isinstance(folder, str) or not folder.strip():
                errors.append(
                    "Each synthetic document folder must be a "
                    "non-empty relative path."
                )
                continue
            parts = Path(folder).parts
            if Path(folder).is_absolute() or ".." in parts:
                errors.append(
                    f"Synthetic document folder {folder!r} must stay "
                    "inside the workstation folder (relative, no ..)."
                )

    _scan_for_keys(template, "workstation", errors,
                   extra_parts=("password", "secret"))
    return errors


def load_workstation_template(path: str | Path) -> dict:
    """Load and validate one workstation template JSON file."""
    file_path = Path(path)
    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(
            f"Workstation template not found: {file_path}"
        ) from exc
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"{file_path.name}: cannot read JSON ({exc})."
        ) from exc
    errors = validate_workstation(data)
    if errors:
        raise ValueError("\n".join(errors))
    record = dict(data)
    record["source_file"] = file_path.name
    return record


# ------------------------------------------------------- exercise packs


def pack_section_errors(text: str) -> list[str]:
    """Check a pack has every required section, in order."""
    headings = [
        line[3:].strip()
        for line in text.splitlines()
        if line.startswith("## ")
    ]
    errors: list[str] = []
    for section in REQUIRED_PACK_SECTIONS:
        if section not in headings:
            errors.append(f"Missing required section: ## {section}")
    present = [h for h in headings if h in REQUIRED_PACK_SECTIONS]
    expected = [s for s in REQUIRED_PACK_SECTIONS if s in headings]
    if present != expected:
        errors.append(
            "Required sections are out of order. Expected order: "
            + ", ".join(REQUIRED_PACK_SECTIONS) + "."
        )
    return errors


def validate_exercise_packs(directory: str | Path) -> list[str]:
    """Return plain-English problems with a pack folder."""
    folder = Path(directory)
    index_path = folder / "index.json"
    if not index_path.is_file():
        return [f"Exercise pack index not found: {index_path}"]
    try:
        index = json.loads(index_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"index.json: cannot read JSON ({exc})."]

    entries = index.get("packs") if isinstance(index, dict) else index
    if not isinstance(entries, list) or not entries:
        return ["index.json must contain a non-empty packs list."]

    errors: list[str] = []
    seen: set[str] = set()
    for position, entry in enumerate(entries):
        label = f"packs[{position}]"
        if not isinstance(entry, dict):
            errors.append(f"{label} must be an object.")
            continue
        scenario_id = _require_text(entry, "scenario_id", label, errors)
        if scenario_id in seen:
            errors.append(f"Duplicate scenario_id {scenario_id!r}.")
        seen.add(scenario_id)
        label = scenario_id or label
        _require_text(entry, "title", label, errors)
        _require_text(entry, "platform", label, errors)
        if entry.get("non_destructive") is not True:
            errors.append(
                f"{label}: non_destructive must be true. Only "
                "harmless, reversible exercises belong in a pack."
            )
        signals = entry.get("expected_signals")
        if not isinstance(signals, list) or not signals or not all(
            isinstance(signal, str) and signal.strip()
            for signal in signals
        ):
            errors.append(
                f"{label}: expected_signals must be a non-empty "
                "list of short descriptions."
            )
        pack_file = entry.get("pack_file")
        if not isinstance(pack_file, str) or not pack_file.strip():
            errors.append(f"{label}: pack_file is required.")
            continue
        pack_path = folder / pack_file
        if Path(pack_file).is_absolute() or ".." in Path(pack_file).parts:
            errors.append(
                f"{label}: pack_file must stay inside the packs "
                "folder."
            )
            continue
        if not pack_path.is_file():
            errors.append(f"{label}: pack file not found: {pack_file}")
            continue
        text = pack_path.read_text(encoding="utf-8")
        for error in pack_section_errors(text):
            errors.append(f"{pack_file}: {error}")
        _scan_for_keys(entry, label, errors)
    return errors


def load_exercise_packs(directory: str | Path) -> list[dict]:
    """Load the pack catalogue, validating index and pack files.

    Each returned entry gains ``source_file`` (the pack file name).
    Raises ``ValueError`` listing every problem found.
    """
    folder = Path(directory)
    errors = validate_exercise_packs(folder)
    if errors:
        raise ValueError("\n".join(errors))
    index = json.loads(
        (folder / "index.json").read_text(encoding="utf-8")
    )
    entries = index.get("packs") if isinstance(index, dict) else index
    packs: list[dict] = []
    for entry in entries:
        record = dict(entry)
        record["source_file"] = entry["pack_file"]
        packs.append(record)
    return packs
