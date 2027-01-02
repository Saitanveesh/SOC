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
# Endpoint agents include the hypervisor guest agent used for health
# checks; the security guest agents above stay the monitoring set.
ENDPOINT_AGENTS = GUEST_AGENTS + ("qemu-guest-agent",)
REQUIRED_SNAPSHOTS = ("clean-install", "training-baseline")

# Victim environment catalogue. Every type below must be present in
# the committed catalogue; all sit on the isolated exercise segment.
ENVIRONMENT_TYPES = (
    "windows11_enterprise",
    "ubuntu_workstation",
    "windows_server",
    "active_directory",
    "internal_web",
    "internal_dns",
    "file_server",
    "employee_workstation",
)
REQUIRED_ENVIRONMENT_TYPES = ENVIRONMENT_TYPES
# Victim environments never sit on management/soc segments.
ENVIRONMENT_SEGMENT = "exercise"
DOCUMENT_FORMATS = ("txt", "md", "csv", "pdf", "docx", "xlsx", "html")
SHARE_ACCESS = ("read-only", "read-write")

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

    _validate_environment_fields(profile, errors, required=False)
    _scan_for_keys(profile, "profile", errors)
    return errors


# ------------------------------------------- victim environment fields


def _os_family(profile: dict) -> str:
    os_name = str(profile.get("os") or "").lower()
    if "windows" in os_name:
        return "windows"
    if "ubuntu" in os_name or "linux" in os_name:
        return "linux"
    return "unknown"


def _validate_fictional_users(users: Any, label: str,
                              errors: list[str],
                              required: bool) -> None:
    if users is None and not required:
        return
    if not isinstance(users, list) or not users:
        errors.append(f"{label} must be a non-empty list.")
        return
    seen: set[str] = set()
    for index, user in enumerate(users):
        item_label = f"{label}[{index}]"
        if not isinstance(user, dict):
            errors.append(f"{item_label} must be an object.")
            continue
        username = _require_text(user, "username", item_label, errors)
        if username and username in seen:
            errors.append(f"Duplicate fictional user {username!r}.")
        seen.add(username)
        _require_text(user, "display_name", item_label, errors)
        _require_text(user, "role", item_label, errors)
        _require_text(user, "department", item_label, errors)
        if user.get("fictional") is not True:
            errors.append(
                f"{item_label} must set fictional to true. Only "
                "invented people belong in the laboratory."
            )
        email = user.get("email")
        if email is not None and (
            not isinstance(email, str) or not email.endswith(".example")
        ):
            errors.append(
                f"{item_label}.email must use a .example domain "
                "so it can never be a real address."
            )


def _validate_document_templates(documents: Any, label: str,
                                 errors: list[str],
                                 required: bool) -> None:
    if documents is None and not required:
        return
    if not isinstance(documents, list) or not documents:
        errors.append(f"{label} must be a non-empty list.")
        return
    seen: set[str] = set()
    for index, document in enumerate(documents):
        item_label = f"{label}[{index}]"
        if not isinstance(document, dict):
            errors.append(f"{item_label} must be an object.")
            continue
        name = _require_text(document, "name", item_label, errors)
        if name and name in seen:
            errors.append(f"Duplicate document template {name!r}.")
        seen.add(name)
        folder = _require_text(document, "folder", item_label, errors)
        if folder and (
            Path(folder).is_absolute() or ".." in Path(folder).parts
        ):
            errors.append(
                f"{item_label}.folder must be a relative folder "
                "inside the workstation (no absolute path, no ..)."
            )
        if document.get("format") not in DOCUMENT_FORMATS:
            errors.append(
                f"{item_label}.format must be one of: "
                + ", ".join(DOCUMENT_FORMATS) + "."
            )
        if document.get("fictional") is not True:
            errors.append(
                f"{item_label} must set fictional to true; document "
                "templates hold invented training data only."
            )
        label_text = _require_text(document, "label", item_label, errors)
        if label_text and "fictional" not in label_text.lower():
            errors.append(
                f"{item_label}.label must say the document is "
                "fictional training material."
            )


def _validate_endpoint_agents(profile: dict, errors: list[str],
                              required: bool) -> None:
    agents = profile.get("endpoint_agents")
    if agents is None and not required:
        return
    if not isinstance(agents, list) or not agents:
        errors.append("endpoint_agents must be a non-empty list.")
        return
    names: list[str] = []
    for index, agent in enumerate(agents):
        label = f"endpoint_agents[{index}]"
        if not isinstance(agent, dict):
            errors.append(f"{label} must be an object.")
            continue
        name = _require_text(agent, "name", label, errors)
        if name and name not in ENDPOINT_AGENTS:
            errors.append(
                f"{label}.name {name!r} is not one of: "
                + ", ".join(ENDPOINT_AGENTS) + "."
            )
        if name in names:
            errors.append(f"Duplicate endpoint agent {name!r}.")
        names.append(name)
        if not isinstance(agent.get("required"), bool):
            errors.append(f"{label}.required must be true or false.")
        _require_text(agent, "source", label, errors)
        installer = _require_text(
            agent, "installer_filename", label, errors)
        if installer and (
            "/" in installer or "\\" in installer or ".." in installer
        ) and installer != "CONFIGURE":
            errors.append(
                f"{label}.installer_filename must be CONFIGURE or "
                "a plain file name, not a path."
            )
        _check_sha256(agent.get("sha256"), f"{label}.sha256", errors)
        _require_text(agent, "verify", label, errors)
    # Monitoring agents must match the operating system family, and
    # the detailed list must agree with the short guest_agents list.
    family = _os_family(profile)
    expected = {"wazuh-agent"}
    if family == "windows":
        expected.add("sysmon")
    elif family == "linux":
        expected.add("auditd")
    for name in sorted(expected - set(names)):
        errors.append(
            f"endpoint_agents must include {name} for a {family} "
            "victim environment."
        )
    guest = profile.get("guest_agents")
    if isinstance(guest, list):
        for name in guest:
            if name in GUEST_AGENTS and name not in names:
                errors.append(
                    f"guest agent {name!r} is missing from "
                    "endpoint_agents; the two lists must agree."
                )


def _validate_services(profile: dict, errors: list[str],
                       required: bool) -> None:
    services = profile.get("services")
    if services is None and not required:
        return
    if not isinstance(services, list) or not services:
        errors.append("services must be a non-empty list.")
        return
    seen: set[str] = set()
    for index, service in enumerate(services):
        label = f"services[{index}]"
        if not isinstance(service, dict):
            errors.append(f"{label} must be an object.")
            continue
        name = _require_text(service, "name", label, errors)
        if name and name in seen:
            errors.append(f"Duplicate service {name!r}.")
        seen.add(name)
        _require_text(service, "purpose", label, errors)
        ports = service.get("planned_ports", [])
        if not isinstance(ports, list) or any(
            isinstance(port, bool) or not isinstance(port, int)
            or not 1 <= port <= 65535 for port in ports
        ):
            errors.append(
                f"{label}.planned_ports must be whole port numbers "
                "from 1 to 65535."
            )
        elif len(set(ports)) != len(ports):
            errors.append(f"{label}.planned_ports has duplicates.")
        if service.get("external_access") is not False:
            errors.append(
                f"{label}.external_access must be false: victim "
                "services are reachable only inside the exercise "
                "segment."
            )


def _validate_network_assignment(profile: dict, errors: list[str],
                                 required: bool) -> None:
    assignment = profile.get("network_assignment")
    if assignment is None and not required:
        return
    if not isinstance(assignment, dict):
        errors.append(
            "network_assignment must be an object with segment, "
            "purpose, allowed_peers and denied."
        )
        return
    segment = assignment.get("segment")
    if segment != profile.get("network_segment"):
        errors.append(
            "network_assignment.segment must match network_segment."
        )
    if segment != ENVIRONMENT_SEGMENT:
        errors.append(
            "Victim environments sit only on the exercise segment; "
            "management and soc segments are never assigned to them."
        )
    _require_text(assignment, "purpose", "network_assignment", errors)
    peers = assignment.get("allowed_peers")
    if not isinstance(peers, list) or not peers or not all(
        isinstance(peer, str) and peer.strip() for peer in peers
    ):
        errors.append(
            "network_assignment.allowed_peers must be a non-empty "
            "list of role or environment names (never addresses)."
        )
    denied = assignment.get("denied")
    if not isinstance(denied, list):
        errors.append("network_assignment.denied must be a list.")
    else:
        for name in ("internet", "campus", "management", "soc"):
            if name not in denied:
                errors.append(
                    f"network_assignment.denied must include {name!r}."
                )


def _validate_recovery(profile: dict, errors: list[str],
                       required: bool) -> None:
    recovery = profile.get("recovery")
    if recovery is None and not required:
        return
    if not isinstance(recovery, dict):
        errors.append(
            "recovery must be an object with baseline_snapshot, "
            "steps and verify."
        )
        return
    baseline = recovery.get("baseline_snapshot")
    snapshots = profile.get("snapshot_plan")
    if baseline not in REQUIRED_SNAPSHOTS:
        errors.append(
            "recovery.baseline_snapshot must be one of: "
            + ", ".join(REQUIRED_SNAPSHOTS) + "."
        )
    elif isinstance(snapshots, list) and baseline not in snapshots:
        errors.append(
            "recovery.baseline_snapshot must be in snapshot_plan."
        )
    for field in ("steps", "verify"):
        steps = recovery.get(field)
        if not isinstance(steps, list) or not steps or not all(
            isinstance(step, str) and step.strip() for step in steps
        ):
            errors.append(
                f"recovery.{field} must be a non-empty list of "
                "plain-English steps."
            )


def _validate_environment_fields(profile: dict, errors: list[str],
                                 required: bool) -> None:
    """Validate the victim-environment fields of one profile.

    With ``required=False`` (plain VM profiles) the fields are
    checked only when present. Catalogue environments require all
    of them; see :func:`validate_environment_definition`.
    """
    env_type = profile.get("environment_type")
    if env_type is None:
        if required:
            errors.append(
                "environment_type is required; use one of: "
                + ", ".join(ENVIRONMENT_TYPES) + "."
            )
    elif env_type not in ENVIRONMENT_TYPES:
        errors.append(
            "environment_type must be one of: "
            + ", ".join(ENVIRONMENT_TYPES) + "."
        )
    if required or "edition" in profile:
        _require_text(profile, "edition", "The profile", errors)
    if required or "purpose" in profile:
        _require_text(profile, "purpose", "The profile", errors)

    dependencies = profile.get("dependencies")
    if dependencies is None:
        if required:
            errors.append(
                "dependencies must be a list of profile_ids this "
                "environment needs (empty when standalone)."
            )
    elif not isinstance(dependencies, list) or not all(
        isinstance(dep, str) and _PROFILE_ID.match(dep)
        for dep in dependencies
    ):
        errors.append(
            "dependencies must be a list of profile_id values."
        )
    elif profile.get("profile_id") in dependencies:
        errors.append("An environment cannot depend on itself.")
    elif len(set(dependencies)) != len(dependencies):
        errors.append("dependencies has duplicates.")

    _validate_services(profile, errors, required)
    _validate_endpoint_agents(profile, errors, required)
    _validate_network_assignment(profile, errors, required)
    _validate_recovery(profile, errors, required)
    # People and documents are required where the environment is a
    # workstation or serves files; servers may still declare them.
    people_required = required and env_type in (
        "windows11_enterprise", "ubuntu_workstation",
        "employee_workstation", "active_directory",
    )
    _validate_fictional_users(
        profile.get("fictional_users"), "fictional_users", errors,
        people_required)
    documents_required = required and env_type in (
        "windows11_enterprise", "ubuntu_workstation",
        "employee_workstation", "file_server",
    )
    _validate_document_templates(
        profile.get("document_templates"), "document_templates",
        errors, documents_required)

    groups = profile.get("fictional_groups")
    if groups is not None:
        if not isinstance(groups, list) or not groups or not all(
            isinstance(group, str) and group.strip() for group in groups
        ):
            errors.append(
                "fictional_groups must be a non-empty list of "
                "invented group names."
            )
    shares = profile.get("shared_folders")
    if shares is not None or (required and env_type == "file_server"):
        if not isinstance(shares, list) or not shares:
            errors.append("shared_folders must be a non-empty list.")
        else:
            for index, share in enumerate(shares):
                label = f"shared_folders[{index}]"
                if not isinstance(share, dict):
                    errors.append(f"{label} must be an object.")
                    continue
                _require_text(share, "name", label, errors)
                _require_text(share, "purpose", label, errors)
                if share.get("access") not in SHARE_ACCESS:
                    errors.append(
                        f"{label}.access must be one of: "
                        + ", ".join(SHARE_ACCESS) + "."
                    )
                if share.get("fictional") is not True:
                    errors.append(
                        f"{label} must set fictional to true; shares "
                        "hold invented training data only."
                    )


def validate_environment_definition(profile: Any) -> list[str]:
    """Problems with one victim environment definition.

    Stricter than :func:`validate_vm_profile`: every catalogue
    field (type, edition, services, endpoint agents, segment
    assignment, recovery, dependencies) must be present and the
    environment must sit on the exercise segment.
    """
    if not isinstance(profile, dict):
        return ["An environment definition must be a JSON object."]
    errors = validate_vm_profile(profile)
    # validate_vm_profile already checked present fields; now
    # require them. Avoid repeating identical messages.
    extra: list[str] = []
    _validate_environment_fields(profile, extra, required=True)
    for error in extra:
        if error not in errors:
            errors.append(error)
    if profile.get("role") != "victim":
        errors.append(
            "A victim environment profile must have role 'victim'."
        )
    if profile.get("network_segment") != ENVIRONMENT_SEGMENT:
        message = (
            "Victim environments sit only on the exercise segment; "
            "management and soc segments are never assigned to them."
        )
        if message not in errors:
            errors.append(message)
    return errors


def validate_victim_environment_catalogue(
    profiles: Any, workstation: Any = None
) -> list[str]:
    """Problems with a whole victim environment catalogue.

    Checks every required environment type is present, profile_ids
    and environment types are unique, dependencies exist and do not
    cycle, and (when given) the employee workstation template is
    valid and linked to a catalogue environment.
    """
    errors: list[str] = []
    if not isinstance(profiles, list) or not profiles:
        return ["The catalogue must be a non-empty list of profiles."]
    by_id: dict[str, dict] = {}
    types: dict[str, str] = {}
    for profile in profiles:
        if not isinstance(profile, dict):
            errors.append("Each catalogue entry must be an object.")
            continue
        label = profile.get("profile_id") or "profile"
        for error in validate_environment_definition(profile):
            errors.append(f"{label}: {error}")
        profile_id = profile.get("profile_id")
        if isinstance(profile_id, str):
            if profile_id in by_id:
                errors.append(f"Duplicate profile_id {profile_id!r}.")
            by_id[profile_id] = profile
        env_type = profile.get("environment_type")
        if isinstance(env_type, str):
            if env_type in types:
                errors.append(
                    f"Duplicate environment_type {env_type!r} "
                    f"({types[env_type]} and {label})."
                )
            types[env_type] = str(label)
    for env_type in REQUIRED_ENVIRONMENT_TYPES:
        if env_type not in types:
            errors.append(
                f"The catalogue is missing a {env_type} environment."
            )
    for profile in by_id.values():
        for dependency in profile.get("dependencies") or []:
            if dependency not in by_id:
                errors.append(
                    f"{profile['profile_id']}: dependency "
                    f"{dependency!r} is not in the catalogue."
                )
    # Dependency cycles would make build order impossible.
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(profile_id: str) -> None:
        if profile_id in visited or profile_id not in by_id:
            return
        if profile_id in visiting:
            errors.append(
                f"Dependency cycle involving {profile_id!r}."
            )
            return
        visiting.add(profile_id)
        for dependency in by_id[profile_id].get("dependencies") or []:
            visit(dependency)
        visiting.discard(profile_id)
        visited.add(profile_id)

    for profile_id in by_id:
        visit(profile_id)
    if workstation is not None:
        for error in validate_workstation(workstation):
            errors.append(f"workstation: {error}")
        if isinstance(workstation, dict):
            linked = workstation.get("environment_profile_ids") or []
            for profile_id in linked:
                if profile_id not in by_id:
                    errors.append(
                        "workstation: environment_profile_ids entry "
                        f"{profile_id!r} is not in the catalogue."
                    )
            if not linked:
                errors.append(
                    "workstation: environment_profile_ids must link "
                    "the template to at least one catalogue "
                    "environment."
                )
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

    _validate_fictional_users(
        template.get("fictional_users"), "fictional_users", errors,
        required=True)
    _validate_document_templates(
        template.get("document_templates"), "document_templates",
        errors, required=False)
    linked = template.get("environment_profile_ids")
    if linked is not None and (
        not isinstance(linked, list) or not linked or not all(
            isinstance(item, str) and _PROFILE_ID.match(item)
            for item in linked
        )
    ):
        errors.append(
            "environment_profile_ids must be a non-empty list of "
            "profile_id values."
        )
    groups = template.get("fictional_groups")
    if groups is not None and (
        not isinstance(groups, list) or not groups or not all(
            isinstance(group, str) and group.strip() for group in groups
        )
    ):
        errors.append(
            "fictional_groups must be a non-empty list of invented "
            "group names."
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


# ------------------------------------------------- environment catalogue

# Physical things that must exist before any catalogue environment
# can be built. The catalogue is templates only; none of this is
# claimed to exist yet.
PHYSICAL_DEPENDENCIES = (
    "Proxmox VE host surveyed and approved for the pilot instance",
    "Official licensed installation media for each environment, "
    "with vendor SHA-256 checksums recorded locally",
    "Offline package with endpoint-agent installers (Wazuh agent, "
    "Sysmon or auditd, QEMU guest agent) and checksums",
    "Isolated exercise network segment with no internet or campus "
    "route, verified by a lab acceptance test",
    "Monitor role receiving endpoint-agent events before exercises",
    "Snapshot storage sized for clean-install and "
    "training-baseline snapshots of every environment",
    "Lead and faculty approval for the pilot build",
)


def _media_status(profile: dict) -> str:
    media = profile.get("official_media") or {}
    slots = [media.get("source"), media.get("filename"),
             media.get("sha256")]
    if all(_is_configure(slot) for slot in slots):
        return "configure_required"
    if any(_is_configure(slot) for slot in slots):
        return "partially_configured"
    return "recorded"


def _environment_summary(profile: dict) -> dict:
    return {
        "profile_id": profile["profile_id"],
        "environment_type": profile["environment_type"],
        "display_name": profile.get("display_name")
        or profile["profile_id"],
        "os": profile["os"],
        "edition": profile["edition"],
        "purpose": profile["purpose"],
        "role": profile["role"],
        "cpu_cores": profile.get("cpu_cores", profile.get("cpu")),
        "memory_mb": profile["memory_mb"],
        "disk_gb": profile["disk_gb"],
        "firmware": profile["firmware"],
        "network_segment": profile["network_segment"],
        "network_assignment": profile["network_assignment"],
        "services": profile["services"],
        "dependencies": profile["dependencies"],
        "guest_agents": profile["guest_agents"],
        "endpoint_agents": profile["endpoint_agents"],
        "snapshot_plan": profile["snapshot_plan"],
        "recovery": profile["recovery"],
        "isolation": profile["isolation"],
        "official_media": profile["official_media"],
        "media_status": _media_status(profile),
        "fictional_users": profile.get("fictional_users", []),
        "fictional_groups": profile.get("fictional_groups", []),
        "document_templates": profile.get("document_templates", []),
        "shared_folders": profile.get("shared_folders", []),
        "applications": profile.get("applications", []),
        "source_file": profile.get("source_file"),
        # Templates only: no machine exists until an administrator
        # builds it from licensed media in the physical lab.
        "deployed": False,
        "status": "template_only",
    }


def victim_environment_catalogue(
    templates_root: str | Path | None = None,
) -> dict:
    """The validated victim environment catalogue, for server wiring.

    ``templates_root`` is the folder holding ``vm-profiles/`` and
    ``workstation/`` (default: the committed
    ``automation/templates``). Returns a JSON-ready dict with one
    entry per environment, the employee workstation template,
    counts, segment totals and the physical dependencies that must
    exist before anything can be built. Raises ``ValueError``
    listing every catalogue problem.
    """
    if templates_root is None:
        root = (
            Path(__file__).resolve().parents[2]
            / "automation" / "templates"
        )
    else:
        root = Path(templates_root)
    profiles = load_vm_profiles(root / "vm-profiles")
    workstation = load_workstation_template(
        root / "workstation" / "employee-template.json")
    errors = validate_victim_environment_catalogue(profiles, workstation)
    if errors:
        raise ValueError("\n".join(errors))
    environments = [
        _environment_summary(profile)
        for profile in sorted(
            profiles,
            key=lambda item: ENVIRONMENT_TYPES.index(
                item["environment_type"]),
        )
    ]
    segments: dict[str, int] = {}
    for environment in environments:
        segment = environment["network_segment"]
        segments[segment] = segments.get(segment, 0) + 1
    return {
        "status": "template_only",
        "deployed": False,
        "detail": (
            "Victim environment templates only. No virtual machine "
            "exists until an administrator builds it from official "
            "licensed media on the surveyed lab hardware."
        ),
        "environments": environments,
        "workstation": workstation,
        "counts": {
            "environments": len(environments),
            "environment_types": len(
                {item["environment_type"] for item in environments}),
            "fictional_users": len(workstation["fictional_users"]),
            "document_templates": len(
                workstation.get("document_templates", [])),
            "media_configure_required": sum(
                1 for item in environments
                if item["media_status"] == "configure_required"),
            "total_cpu_cores": sum(
                item["cpu_cores"] for item in environments),
            "total_memory_mb": sum(
                item["memory_mb"] for item in environments),
            "total_disk_gb": sum(
                item["disk_gb"] for item in environments),
        },
        "segments": segments,
        "resource_note": (
            "Resource totals are the sum if every environment were "
            "built at once. The pilot instance builds a subset on "
            "three or four machines, sized after the hardware survey."
        ),
        "physical_dependencies": list(PHYSICAL_DEPENDENCIES),
    }


# Shorter alias for server wiring.
environment_catalogue = victim_environment_catalogue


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
