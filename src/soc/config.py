"""Validated lab configuration.

One JSON file describes one lab instance: its ID, which machine plays
each role, the networks, the victim operating system, monitoring,
virtualization, safety controls and AI settings. Machine names and
addresses come from the file, never from source code, so the same code
works on different computers.

Two modes:

- strict (default): every required field must be filled in correctly.
  Use this for a real local configuration file.
- template (``strict=False``): empty strings and ``null`` numbers are
  allowed as placeholders, so the committed example file can be checked
  for shape. Types, unknown fields and the safety invariants below are
  still enforced in both modes.

Safety invariants (foundation phase, cannot be configured away):
external connectivity is not allowed, the AI module may not use an
external API, AI live actions are not allowed, AI mode is
synthetic-only, human approval is required, and a victim snapshot is
required. Password-like fields are rejected anywhere in the file.

Validation never raises for bad content: it returns a list of plain
English error messages, one per problem, so a person can fix them all
in one pass.
"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

ROLES = ("attacker", "victim", "monitor", "blue_team")
MONITORING_TOOLS = ("wazuh", "suricata", "zeek", "sysmon")
VICTIM_PLATFORMS = ("Windows VM", "Linux VM")
VIRTUALIZATION_PLATFORMS = ("proxmox_ve",)
DEPLOYMENT_STATUSES = ("planned",)

_INSTANCE_ID = re.compile(r"^[A-Z][A-Z0-9-]{2,31}$")
_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
_FORBIDDEN_KEY_PARTS = ("password", "secret", "token", "credential", "api_key")

_TOP_LEVEL = {
    "instance_id",
    "deployment_status",
    "roles",
    "network",
    "training_target",
    "monitoring",
    "virtualization",
    "ai",
    "safety",
}
_ROLE_FIELDS = {
    "attacker": {"host", "address"},
    "victim": {"host", "address", "vm_name"},
    "monitor": {"host", "management_address", "capture_interface"},
    "blue_team": {"host", "address"},
}
_NETWORK_FIELDS = {
    "exercise_subnet",
    "management_subnet",
    "mirror_source",
    "mirror_destination",
    "internal_time_server",
    "external_connectivity_allowed",
}
_TARGET_FIELDS = {
    "platform",
    "os_version",
    "application",
    "version",
    "media_checksum",
    "baseline_snapshot",
}
_MONITORING_FIELDS = {"tools", "event_retention_days", "health_check_interval_seconds"}
_VIRTUALIZATION_FIELDS = {"platform", "victim_vm"}
_VICTIM_VM_FIELDS = {"cpu_cores", "memory_mb", "disk_gb", "snapshot_required"}
_AI_FIELDS = {
    "enabled",
    "mode",
    "external_api_allowed",
    "live_actions_allowed",
    "require_human_approval",
    "model",
}
_SAFETY_FIELDS = {"faculty_approval", "isolation_verified", "snapshot_verified"}


class ConfigError(Exception):
    """Raised when a configuration file cannot be loaded or is invalid."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = list(errors)
        super().__init__("; ".join(self.errors))


def _is_bool(value: Any) -> bool:
    return isinstance(value, bool)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class _Checker:
    def __init__(self, strict: bool) -> None:
        self.strict = strict
        self.errors: list[str] = []

    def error(self, path: str, message: str) -> None:
        self.errors.append(f"{path}: {message}")

    def section(self, data: dict, name: str, fields: set[str]) -> dict:
        value = data.get(name)
        if value is None:
            self.error(name, "section is missing")
            return {}
        if not isinstance(value, dict):
            self.error(name, "must be an object")
            return {}
        for key in sorted(set(value) - fields):
            self.error(f"{name}.{key}", "unknown field (check spelling)")
        for key in sorted(fields - set(value)):
            self.error(f"{name}.{key}", "field is missing")
        return value

    def text(self, section: dict, path: str, key: str) -> str:
        """Required text field. Empty is a placeholder in template mode."""
        value = section.get(key)
        if value is None and key not in section:
            return ""  # missing-field error already recorded
        if not isinstance(value, str):
            self.error(path, "must be text")
            return ""
        if self.strict and not value.strip():
            self.error(path, "must not be empty")
        return value

    def boolean(self, section: dict, path: str, key: str) -> bool | None:
        value = section.get(key)
        if value is None and key not in section:
            return None
        if not _is_bool(value):
            self.error(path, "must be true or false")
            return None
        return value

    def invariant_false(self, section: dict, path: str, key: str, why: str) -> None:
        value = self.boolean(section, path, key)
        if value is True:
            self.error(path, f"must be false: {why}")

    def invariant_true(self, section: dict, path: str, key: str, why: str) -> None:
        value = self.boolean(section, path, key)
        if value is False:
            self.error(path, f"must be true: {why}")

    def positive_int(
        self, section: dict, path: str, key: str, minimum: int
    ) -> int | None:
        value = section.get(key)
        if value is None:
            if key in section and self.strict:
                self.error(path, "must be filled in (a whole number)")
            return None
        if not _is_int(value):
            self.error(path, "must be a whole number")
            return None
        if value < minimum:
            self.error(path, f"must be at least {minimum}")
        return value

    def ip_address(self, section: dict, path: str, key: str) -> str:
        value = self.text(section, path, key)
        if value:
            try:
                ipaddress.ip_address(value)
            except ValueError:
                self.error(path, f"{value!r} is not a valid IP address")
        return value

    def subnet(self, section: dict, path: str, key: str):
        value = self.text(section, path, key)
        if not value:
            return None
        try:
            # strict=True: the address must be the network address
            # itself (192.0.2.0/24), not a host inside it
            # (192.0.2.10/24), which usually means a typing mistake.
            return ipaddress.ip_network(value, strict=True)
        except ValueError:
            self.error(
                path,
                f"{value!r} is not a valid subnet; use the network "
                "address such as 192.0.2.0/24",
            )
            return None


_MAX_DEPTH = 32
_MAX_FILE_BYTES = 1024 * 1024


def _check_forbidden_keys(
    data: Any, path: str, checker: _Checker, depth: int = 0
) -> None:
    if depth > _MAX_DEPTH:
        checker.error(path or "configuration", "nested too deeply")
        return
    if isinstance(data, dict):
        for key, value in data.items():
            key_path = f"{path}.{key}" if path else str(key)
            if any(part in str(key).lower() for part in _FORBIDDEN_KEY_PARTS):
                checker.error(
                    key_path,
                    "passwords and secrets must never be stored in this file",
                )
            _check_forbidden_keys(value, key_path, checker, depth + 1)
    elif isinstance(data, list):
        for index, value in enumerate(data):
            _check_forbidden_keys(value, f"{path}[{index}]", checker, depth + 1)


def validate_config(data: Any, *, strict: bool = True) -> list[str]:
    """Return a list of human-readable problems; empty means valid."""
    checker = _Checker(strict)
    if not isinstance(data, dict):
        return ["configuration: the file must contain one JSON object"]
    _check_forbidden_keys(data, "", checker)
    for key in sorted(set(data) - _TOP_LEVEL):
        checker.error(key, "unknown field (check spelling)")
    for key in sorted(_TOP_LEVEL - set(data)):
        checker.error(key, "field is missing")

    instance_id = checker.text(data, "instance_id", "instance_id")
    if instance_id and not _INSTANCE_ID.match(instance_id):
        checker.error(
            "instance_id",
            "use capital letters, digits and hyphens, for example PTI-01",
        )
    status = checker.text(data, "deployment_status", "deployment_status")
    if status and status not in DEPLOYMENT_STATUSES:
        checker.error(
            "deployment_status",
            "must be 'planned' in this foundation phase; the lab is not deployed",
        )

    roles = checker.section(data, "roles", set(ROLES))
    addresses: dict[str, str] = {}
    for role in ROLES:
        fields = _ROLE_FIELDS[role]
        role_data = checker.section(roles, role, fields) if roles else {}
        if not role_data and role not in roles:
            continue
        checker.text(role_data, f"roles.{role}.host", "host")
        address_key = "management_address" if role == "monitor" else "address"
        address = checker.ip_address(
            role_data, f"roles.{role}.{address_key}", address_key
        )
        if address:
            if address in addresses:
                checker.error(
                    f"roles.{role}.{address_key}",
                    f"same address as {addresses[address]}; each role needs "
                    "its own address",
                )
            addresses[address] = f"roles.{role}"
        if role == "victim":
            checker.text(role_data, "roles.victim.vm_name", "vm_name")
        if role == "monitor":
            checker.text(
                role_data, "roles.monitor.capture_interface", "capture_interface"
            )

    network = checker.section(data, "network", _NETWORK_FIELDS)
    exercise = checker.subnet(network, "network.exercise_subnet", "exercise_subnet")
    management = checker.subnet(
        network, "network.management_subnet", "management_subnet"
    )
    if (
        exercise is not None
        and management is not None
        and exercise.overlaps(management)
    ):
        checker.error(
            "network",
            "exercise and management subnets overlap; keep them separate",
        )
    # Each role address must sit in its own network: attacker and
    # victim on the exercise network, monitor and blue team on the
    # management network. An address in the wrong network would break
    # the isolation design on paper before any cable is plugged in.
    role_networks = {
        "attacker": ("exercise", exercise),
        "victim": ("exercise", exercise),
        "monitor": ("management", management),
        "blue_team": ("management", management),
    }
    for role, (network_name, subnet) in role_networks.items():
        address = next(
            (addr for addr, owner in addresses.items() if owner == f"roles.{role}"),
            None,
        )
        if address is None or subnet is None:
            continue
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            continue  # invalid address already reported above
        if parsed.version != subnet.version or parsed not in subnet:
            checker.error(
                f"roles.{role}",
                f"address {address} is not inside the {network_name} "
                f"subnet {subnet}; check the role assignment",
            )
    mirror_source = checker.text(network, "network.mirror_source", "mirror_source")
    mirror_destination = checker.text(
        network, "network.mirror_destination", "mirror_destination"
    )
    if mirror_source and mirror_source == mirror_destination:
        checker.error(
            "network.mirror_destination",
            "must differ from mirror_source; the capture copy needs "
            "its own destination",
        )
    checker.ip_address(
        network, "network.internal_time_server", "internal_time_server"
    )
    checker.invariant_false(
        network,
        "network.external_connectivity_allowed",
        "external_connectivity_allowed",
        "the exercise network must stay isolated from internet and campus",
    )

    target = checker.section(data, "training_target", _TARGET_FIELDS)
    platform = checker.text(target, "training_target.platform", "platform")
    if platform and platform not in VICTIM_PLATFORMS:
        checker.error(
            "training_target.platform",
            f"must be one of {', '.join(VICTIM_PLATFORMS)}",
        )
    checker.text(target, "training_target.os_version", "os_version")
    checker.text(target, "training_target.application", "application")
    checker.text(target, "training_target.version", "version")
    checksum = checker.text(target, "training_target.media_checksum", "media_checksum")
    if checksum and not _SHA256.match(checksum):
        checker.error(
            "training_target.media_checksum",
            "must be a 64-character SHA-256 checksum of the official install media",
        )
    checker.text(target, "training_target.baseline_snapshot", "baseline_snapshot")

    monitoring = checker.section(data, "monitoring", _MONITORING_FIELDS)
    tools = monitoring.get("tools")
    if tools is not None:
        if not isinstance(tools, list) or not all(
            isinstance(tool, str) for tool in tools
        ):
            checker.error("monitoring.tools", "must be a list of tool names")
        else:
            for tool in tools:
                if tool not in MONITORING_TOOLS:
                    checker.error(
                        "monitoring.tools",
                        f"{tool!r} is not a known tool; known tools: "
                        f"{', '.join(MONITORING_TOOLS)}",
                    )
            if len(set(tools)) != len(tools):
                checker.error("monitoring.tools", "contains duplicates")
            if checker.strict:
                for required in ("wazuh", "suricata"):
                    if required not in tools:
                        checker.error(
                            "monitoring.tools",
                            f"must include {required} for the first instance",
                        )
    checker.positive_int(
        monitoring, "monitoring.event_retention_days", "event_retention_days", 1
    )
    checker.positive_int(
        monitoring,
        "monitoring.health_check_interval_seconds",
        "health_check_interval_seconds",
        5,
    )

    virtualization = checker.section(data, "virtualization", _VIRTUALIZATION_FIELDS)
    virt_platform = checker.text(
        virtualization, "virtualization.platform", "platform"
    )
    if virt_platform and virt_platform not in VIRTUALIZATION_PLATFORMS:
        checker.error(
            "virtualization.platform",
            "only proxmox_ve is planned, subject to the hardware survey",
        )
    victim_vm = checker.section(virtualization, "victim_vm", _VICTIM_VM_FIELDS)
    checker.positive_int(
        victim_vm, "virtualization.victim_vm.cpu_cores", "cpu_cores", 1
    )
    checker.positive_int(
        victim_vm, "virtualization.victim_vm.memory_mb", "memory_mb", 1024
    )
    checker.positive_int(victim_vm, "virtualization.victim_vm.disk_gb", "disk_gb", 10)
    checker.invariant_true(
        victim_vm,
        "virtualization.victim_vm.snapshot_required",
        "snapshot_required",
        "a clean snapshot is required before every exercise",
    )

    ai = checker.section(data, "ai", _AI_FIELDS)
    checker.boolean(ai, "ai.enabled", "enabled")
    mode = checker.text(ai, "ai.mode", "mode")
    if mode and mode != "synthetic_only":
        checker.error("ai.mode", "must be 'synthetic_only' in this foundation phase")
    checker.invariant_false(
        ai,
        "ai.external_api_allowed",
        "external_api_allowed",
        "no cloud AI or external API calls from the range",
    )
    checker.invariant_false(
        ai,
        "ai.live_actions_allowed",
        "live_actions_allowed",
        "AI may not act on the live lab in this foundation phase",
    )
    checker.invariant_true(
        ai,
        "ai.require_human_approval",
        "require_human_approval",
        "a human must approve every suggested action",
    )
    model = ai.get("model")
    if model is not None and not isinstance(model, str):
        checker.error("ai.model", "must be text (empty until a model is selected)")

    safety = checker.section(data, "safety", _SAFETY_FIELDS)
    for key in sorted(_SAFETY_FIELDS):
        checker.boolean(safety, f"safety.{key}", key)

    return checker.errors


def load_config(path: str | Path, *, strict: bool = True) -> dict:
    """Load and validate a configuration file.

    Raises ConfigError with plain-English messages when the file is
    missing, is not valid JSON, or fails validation.
    """
    config_path = Path(path)
    try:
        if config_path.stat().st_size > _MAX_FILE_BYTES:
            raise ConfigError(
                [f"{config_path} is larger than 1 MB; a lab "
                 "configuration is a small JSON file"]
            )
        raw = config_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise ConfigError(
            [f"configuration file not found: {config_path}"]
        ) from None
    except OSError as exc:
        raise ConfigError([f"cannot read {config_path}: {exc.strerror}"]) from None

    def no_duplicates(pairs: list) -> dict:
        obj: dict = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate field {key!r}")
            obj[key] = value
        return obj

    try:
        data = json.loads(raw, object_pairs_hook=no_duplicates)
    except ValueError as exc:
        # Duplicate keys: silently keeping the last value could hide
        # a safety field set twice with different values.
        if isinstance(exc, json.JSONDecodeError):
            raise ConfigError(
                [f"{config_path} is not valid JSON (line {exc.lineno}: {exc.msg})"]
            ) from None
        raise ConfigError([f"{config_path}: {exc}"]) from None
    except RecursionError:
        raise ConfigError(
            [f"{config_path} is nested too deeply"]
        ) from None
    errors = validate_config(data, strict=strict)
    if errors:
        raise ConfigError(errors)
    return data
