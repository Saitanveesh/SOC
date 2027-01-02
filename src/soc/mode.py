"""Development / laboratory mode and lab configuration.

The platform runs in one of two modes:

- ``development`` (the default): demo data, labelled mocks and
  synthetic samples are allowed. Nothing here is evidence about a
  real lab.
- ``laboratory``: the real lab. Demo credentials, synthetic data,
  insecure TLS and un-attested network isolation are refused at
  start-up (see :func:`lab_start_errors`), and unconfigured real
  adapters report ``unavailable`` -- never a mock dressed up as real.

Mode resolution order, highest first:

1. an explicit CLI override (``cli_mode`` argument),
2. the ``SOC_MODE`` environment variable,
3. ``"mode"`` in the JSON config file (path from the ``config_path``
   argument or the ``SOC_CONFIG`` environment variable),
4. ``development``.

The config file never holds secret *values*. It names environment
variables (``token_env``, ``password_env``) and the secret is read
from the environment at run time. A config key that tries to carry
a password or token value is rejected.

This module opens no network connection and runs no command.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from .ingest import FORMATS
from .monitoring import ROLES

DEVELOPMENT = "development"
LABORATORY = "laboratory"
MODES = (DEVELOPMENT, LABORATORY)

MODE_ENV = "SOC_MODE"
CONFIG_ENV = "SOC_CONFIG"

# Public, documented demo credentials. Kept in step with
# soc.demo.DEMO_USERS by hand: importing soc.demo here would pull in
# soc.server, which is expected to import this module.
DEMO_CREDENTIALS = {
    "admin": "demo-admin-change-me",
    "analyst": "demo-analyst-change-me",
    "viewer": "demo-viewer-change-me",
}
DEMO_USERNAMES = tuple(DEMO_CREDENTIALS)

# Isolation checks a person must attest to before laboratory mode
# starts. All five must be true, with who checked and when.
REQUIRED_ISOLATION_CHECKS = (
    "exercise_network_isolated",
    "no_internet_route",
    "no_campus_route",
    "management_restricted",
    "firewall_rules_checked",
)

_TOP_KEYS = {
    "mode", "instance_id", "exercise_id", "bind_host",
    "allow_remote_management", "proxmox", "wazuh", "ingestion",
    "isolation", "security",
}
_PROXMOX_KEYS = {
    "base_url", "node", "token_env", "ca_bundle", "verify_tls",
    "allow_insecure_dev",
}
_WAZUH_KEYS = {
    "base_url", "username", "password_env", "token_env", "ca_bundle",
    "verify_tls",
}
_INGESTION_KEYS = {"sources", "poll_seconds", "role_map", "role_map_path"}
_SOURCE_KEYS = {
    "name", "format", "path", "instance_id", "exercise_id", "synthetic",
}
_ISOLATION_KEYS = {"verified_by", "verified_at", "checks"}
_SECURITY_KEYS = {
    "tls_cert_path", "tls_key_path", "tls_ca_path", "require_tls",
    "mfa_required_roles", "session_idle_minutes",
    "session_absolute_hours",
}
USER_ROLE_NAMES = ("admin", "analyst", "viewer", "faculty", "student")

_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_HOSTNAME = re.compile(
    r"^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$"
)


class LabConfigError(ValueError):
    """The lab configuration is invalid; ``errors`` lists every problem."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = list(errors)
        super().__init__(
            "invalid lab configuration:\n"
            + "\n".join(f"- {error}" for error in self.errors)
        )


@dataclass(frozen=True)
class ProxmoxConfig:
    base_url: str | None = None
    node: str | None = None
    token_env: str = "SOC_PROXMOX_TOKEN"
    ca_bundle: str | None = None
    verify_tls: bool = True
    allow_insecure_dev: bool = False

    @property
    def configured(self) -> bool:
        return bool(self.base_url)


@dataclass(frozen=True)
class WazuhConfig:
    base_url: str | None = None
    username: str | None = None
    password_env: str = "SOC_WAZUH_PASSWORD"
    token_env: str = "SOC_WAZUH_TOKEN"
    ca_bundle: str | None = None
    verify_tls: bool = True

    @property
    def configured(self) -> bool:
        return bool(self.base_url)


@dataclass(frozen=True)
class IngestionSource:
    name: str
    format: str
    path: str
    instance_id: str | None = None
    exercise_id: str | None = None
    synthetic: bool = False


@dataclass(frozen=True)
class IngestionConfig:
    sources: tuple[IngestionSource, ...] = ()
    poll_seconds: float = 5.0
    role_map: dict[str, str] = field(default_factory=dict)
    role_map_path: str | None = None


@dataclass(frozen=True)
class IsolationConfig:
    verified_by: str | None = None
    verified_at: str | None = None
    checks: dict[str, bool] = field(default_factory=dict)

    def problems(self) -> list[str]:
        """Plain-English reasons this attestation is incomplete."""
        problems: list[str] = []
        if not (self.verified_by or "").strip():
            problems.append(
                "isolation.verified_by is missing: name the person who "
                "checked the lab network isolation"
            )
        if not (self.verified_at or "").strip():
            problems.append(
                "isolation.verified_at is missing: record when the "
                "isolation was checked (ISO date or date-time)"
            )
        elif not _is_iso_time(self.verified_at):
            problems.append(
                f"isolation.verified_at {self.verified_at!r} is not an "
                "ISO date or date-time"
            )
        elif _iso_moment(self.verified_at) > (
                datetime.now(timezone.utc) + timedelta(minutes=5)):
            problems.append(
                "isolation.verified_at is in the future; an "
                "attestation cannot pre-date the check it records"
            )
        for check in REQUIRED_ISOLATION_CHECKS:
            if self.checks.get(check) is not True:
                problems.append(
                    f"isolation check {check!r} is not confirmed true"
                )
        for check in sorted(set(self.checks) - set(REQUIRED_ISOLATION_CHECKS)):
            problems.append(f"unknown isolation check {check!r}")
        return problems

    @property
    def complete(self) -> bool:
        return not self.problems()


@dataclass(frozen=True)
class SecurityConfig:
    """Console TLS, MFA and session settings. Paths, never secrets."""

    tls_cert_path: str | None = None
    tls_key_path: str | None = None
    tls_ca_path: str | None = None
    require_tls: bool = False
    mfa_required_roles: tuple[str, ...] = ()
    session_idle_minutes: int = 30
    session_absolute_hours: int = 12


@dataclass(frozen=True)
class LabConfig:
    """Resolved mode and lab settings. Secrets are env names only."""

    mode: str = DEVELOPMENT
    instance_id: str = "PTI-01"
    exercise_id: str | None = None
    bind_host: str = "127.0.0.1"
    allow_remote_management: bool = False
    proxmox: ProxmoxConfig = field(default_factory=ProxmoxConfig)
    wazuh: WazuhConfig = field(default_factory=WazuhConfig)
    ingestion: IngestionConfig = field(default_factory=IngestionConfig)
    isolation: IsolationConfig = field(default_factory=IsolationConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    config_path: str | None = None
    mode_source: str = "default"

    @property
    def is_laboratory(self) -> bool:
        return self.mode == LABORATORY

    @property
    def is_development(self) -> bool:
        return self.mode == DEVELOPMENT

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        *,
        mode: str | None = None,
        config_path: str | None = None,
        mode_source: str = "config file",
    ) -> "LabConfig":
        errors = validate_config_data(data)
        if mode is not None and mode not in MODES:
            errors.append(
                f"mode {mode!r} is not valid; use 'development' or "
                "'laboratory'"
            )
        if errors:
            raise LabConfigError(errors)
        proxmox = data.get("proxmox") or {}
        wazuh = data.get("wazuh") or {}
        ingestion = data.get("ingestion") or {}
        isolation = data.get("isolation") or {}
        security = data.get("security") or {}
        return cls(
            mode=mode or data.get("mode") or DEVELOPMENT,
            instance_id=data.get("instance_id") or "PTI-01",
            exercise_id=data.get("exercise_id") or None,
            bind_host=data.get("bind_host") or "127.0.0.1",
            allow_remote_management=bool(
                data.get("allow_remote_management", False)
            ),
            proxmox=ProxmoxConfig(
                base_url=proxmox.get("base_url") or None,
                node=proxmox.get("node") or None,
                token_env=proxmox.get("token_env") or "SOC_PROXMOX_TOKEN",
                ca_bundle=proxmox.get("ca_bundle") or None,
                verify_tls=proxmox.get("verify_tls", True),
                allow_insecure_dev=proxmox.get("allow_insecure_dev", False),
            ),
            wazuh=WazuhConfig(
                base_url=wazuh.get("base_url") or None,
                username=wazuh.get("username") or None,
                password_env=wazuh.get("password_env")
                or "SOC_WAZUH_PASSWORD",
                token_env=wazuh.get("token_env") or "SOC_WAZUH_TOKEN",
                ca_bundle=wazuh.get("ca_bundle") or None,
                verify_tls=wazuh.get("verify_tls", True),
            ),
            ingestion=IngestionConfig(
                sources=tuple(
                    IngestionSource(
                        name=source["name"],
                        format=source["format"],
                        path=source["path"],
                        instance_id=source.get("instance_id") or None,
                        exercise_id=source.get("exercise_id") or None,
                        synthetic=bool(source.get("synthetic", False)),
                    )
                    for source in ingestion.get("sources") or ()
                ),
                poll_seconds=float(ingestion.get("poll_seconds", 5.0)),
                role_map=dict(ingestion.get("role_map") or {}),
                role_map_path=ingestion.get("role_map_path") or None,
            ),
            isolation=IsolationConfig(
                verified_by=isolation.get("verified_by") or None,
                verified_at=isolation.get("verified_at") or None,
                checks=dict(isolation.get("checks") or {}),
            ),
            security=SecurityConfig(
                tls_cert_path=security.get("tls_cert_path") or None,
                tls_key_path=security.get("tls_key_path") or None,
                tls_ca_path=security.get("tls_ca_path") or None,
                require_tls=bool(security.get("require_tls", False)),
                mfa_required_roles=tuple(
                    security.get("mfa_required_roles") or ()
                ),
                session_idle_minutes=int(
                    security.get("session_idle_minutes", 30)
                ),
                session_absolute_hours=int(
                    security.get("session_absolute_hours", 12)
                ),
            ),
            config_path=config_path,
            mode_source=mode_source if mode or data.get("mode") else "default",
        )

    def to_dict(self) -> dict:
        """JSON-safe view for status APIs. Contains no secret values."""
        return {
            "mode": self.mode,
            "mode_source": self.mode_source,
            "instance_id": self.instance_id,
            "exercise_id": self.exercise_id,
            "bind_host": self.bind_host,
            "allow_remote_management": self.allow_remote_management,
            "config_path": self.config_path,
            "proxmox": {
                "configured": self.proxmox.configured,
                "base_url": self.proxmox.base_url,
                "node": self.proxmox.node,
                "token_env": self.proxmox.token_env,
                "ca_bundle": self.proxmox.ca_bundle,
                "verify_tls": self.proxmox.verify_tls,
                "allow_insecure_dev": self.proxmox.allow_insecure_dev,
            },
            "wazuh": {
                "configured": self.wazuh.configured,
                "base_url": self.wazuh.base_url,
                "username": self.wazuh.username,
                "password_env": self.wazuh.password_env,
                "token_env": self.wazuh.token_env,
                "ca_bundle": self.wazuh.ca_bundle,
                "verify_tls": self.wazuh.verify_tls,
            },
            "ingestion": {
                "poll_seconds": self.ingestion.poll_seconds,
                "sources": [
                    {
                        "name": source.name,
                        "format": source.format,
                        "path": source.path,
                        "instance_id": source.instance_id,
                        "exercise_id": source.exercise_id,
                        "synthetic": source.synthetic,
                    }
                    for source in self.ingestion.sources
                ],
            },
            "security": {
                "tls_configured": bool(
                    self.security.tls_cert_path
                    and self.security.tls_key_path
                ),
                "require_tls": self.security.require_tls,
                "mfa_required_roles": list(
                    self.security.mfa_required_roles
                ),
                "session_idle_minutes": self.security.session_idle_minutes,
                "session_absolute_hours": (
                    self.security.session_absolute_hours
                ),
            },
            "isolation": {
                "verified_by": self.isolation.verified_by,
                "verified_at": self.isolation.verified_at,
                "checks": dict(self.isolation.checks),
                "complete": self.isolation.complete,
            },
        }


def _is_iso_time(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    text = value.strip().replace("Z", "+00:00")
    try:
        datetime.fromisoformat(text)
        return True
    except ValueError:
        return False


def _iso_moment(value: Any) -> datetime:
    """Parse ISO date/datetime to an aware moment (UTC if naive)."""
    parsed = datetime.fromisoformat(
        str(value).strip().replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _is_secret_value_key(key: str) -> bool:
    """True for keys that would carry a secret value, not an env name."""
    lowered = key.strip().lower()
    if lowered.endswith("_env"):
        return False
    return (
        lowered in {"password", "token", "secret", "api_key", "apikey",
                    "credential", "credentials", "private_key"}
        or lowered.endswith(("_password", "_token", "_secret", "_api_key"))
    )


def _check_section(
    data: Mapping[str, Any],
    section: str,
    allowed: set[str],
    errors: list[str],
) -> Mapping[str, Any]:
    value = data.get(section)
    if value is None:
        return {}
    if not isinstance(value, dict):
        errors.append(f"{section} must be an object")
        return {}
    for key in value:
        if _is_secret_value_key(str(key)):
            errors.append(
                f"{section}.{key} would store a secret value in the "
                "config file; name an environment variable instead "
                "(for example token_env or password_env)"
            )
        elif key not in allowed:
            errors.append(
                f"unknown key {section}.{key}; allowed keys are "
                + ", ".join(sorted(allowed))
            )
    return value


def _check_text(
    section: Mapping[str, Any], key: str, label: str,
    errors: list[str], *, required: bool = False,
) -> None:
    value = section.get(key)
    if value is None:
        if required:
            errors.append(f"{label} is required and must be non-empty text")
        return
    if not isinstance(value, str) or (required and not value.strip()):
        errors.append(f"{label} must be non-empty text")


def _check_bool(
    section: Mapping[str, Any], key: str, label: str, errors: list[str]
) -> None:
    if key in section and not isinstance(section[key], bool):
        errors.append(f"{label} must be true or false")


def _check_env_name(
    section: Mapping[str, Any], key: str, label: str, errors: list[str]
) -> None:
    value = section.get(key)
    if value is None:
        return
    if not isinstance(value, str) or not _ENV_NAME.match(value):
        errors.append(
            f"{label} must be an environment variable name such as "
            "SOC_PROXMOX_TOKEN (letters, digits and underscores)"
        )


def _check_base_url(
    section: Mapping[str, Any], label: str, errors: list[str]
) -> None:
    value = section.get("base_url")
    if value is None:
        return
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{label}.base_url must be non-empty text")
    elif not value.strip().lower().startswith("https://"):
        errors.append(
            f"{label}.base_url must start with https:// ; plain http "
            "is refused for real lab services"
        )


def validate_config_data(data: Any) -> list[str]:
    """All plain-English problems with a config dict (empty = valid)."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["lab configuration must be a JSON object"]
    for key in data:
        if _is_secret_value_key(str(key)):
            errors.append(
                f"{key} would store a secret value in the config file; "
                "name an environment variable instead"
            )
        elif key not in _TOP_KEYS:
            errors.append(
                f"unknown key {key!r}; allowed keys are "
                + ", ".join(sorted(_TOP_KEYS))
            )
    mode = data.get("mode")
    if mode is not None and mode not in MODES:
        errors.append(
            f"mode {mode!r} is not valid; use 'development' or 'laboratory'"
        )
    _check_text(data, "instance_id", "instance_id", errors)
    _check_text(data, "exercise_id", "exercise_id", errors)
    _check_text(data, "bind_host", "bind_host", errors)
    bind_host = data.get("bind_host")
    if isinstance(bind_host, str) and bind_host.strip():
        if not _valid_host(bind_host.strip()):
            errors.append(
                f"bind_host {bind_host!r} is not a plain IP address or "
                "hostname (no scheme, port or path)"
            )
    _check_bool(data, "allow_remote_management",
                "allow_remote_management", errors)

    proxmox = _check_section(data, "proxmox", _PROXMOX_KEYS, errors)
    _check_base_url(proxmox, "proxmox", errors)
    _check_text(proxmox, "node", "proxmox.node", errors)
    _check_text(proxmox, "ca_bundle", "proxmox.ca_bundle", errors)
    _check_env_name(proxmox, "token_env", "proxmox.token_env", errors)
    _check_bool(proxmox, "verify_tls", "proxmox.verify_tls", errors)
    _check_bool(proxmox, "allow_insecure_dev",
                "proxmox.allow_insecure_dev", errors)

    wazuh = _check_section(data, "wazuh", _WAZUH_KEYS, errors)
    _check_base_url(wazuh, "wazuh", errors)
    _check_text(wazuh, "username", "wazuh.username", errors)
    _check_text(wazuh, "ca_bundle", "wazuh.ca_bundle", errors)
    _check_env_name(wazuh, "password_env", "wazuh.password_env", errors)
    _check_env_name(wazuh, "token_env", "wazuh.token_env", errors)
    _check_bool(wazuh, "verify_tls", "wazuh.verify_tls", errors)

    ingestion = _check_section(data, "ingestion", _INGESTION_KEYS, errors)
    poll = ingestion.get("poll_seconds")
    if poll is not None and (
        isinstance(poll, bool)
        or not isinstance(poll, (int, float))
        or not 1 <= poll <= 3600
    ):
        errors.append("ingestion.poll_seconds must be a number from 1 to 3600")
    role_map = ingestion.get("role_map")
    if role_map is not None:
        if not isinstance(role_map, dict):
            errors.append(
                "ingestion.role_map must be an object mapping an address "
                "or hostname to a role name"
            )
        else:
            for key, role in role_map.items():
                if role not in ROLES:
                    errors.append(
                        f"ingestion.role_map[{key!r}] must be one of "
                        + ", ".join(ROLES)
                    )
    _check_text(ingestion, "role_map_path", "ingestion.role_map_path", errors)
    sources = ingestion.get("sources")
    if sources is not None:
        if not isinstance(sources, list):
            errors.append("ingestion.sources must be a list")
        else:
            seen: set[str] = set()
            for index, source in enumerate(sources):
                label = f"ingestion.sources[{index}]"
                if not isinstance(source, dict):
                    errors.append(f"{label} must be an object")
                    continue
                for key in source:
                    if _is_secret_value_key(str(key)):
                        errors.append(
                            f"{label}.{key} would store a secret value; "
                            "secrets belong in environment variables"
                        )
                    elif key not in _SOURCE_KEYS:
                        errors.append(
                            f"unknown key {label}.{key}; allowed keys are "
                            + ", ".join(sorted(_SOURCE_KEYS))
                        )
                _check_text(source, "name", f"{label}.name", errors,
                            required=True)
                _check_text(source, "path", f"{label}.path", errors,
                            required=True)
                _check_text(source, "instance_id", f"{label}.instance_id",
                            errors)
                _check_text(source, "exercise_id", f"{label}.exercise_id",
                            errors)
                _check_bool(source, "synthetic", f"{label}.synthetic", errors)
                fmt = source.get("format")
                if fmt not in FORMATS:
                    errors.append(
                        f"{label}.format must be one of "
                        + ", ".join(FORMATS)
                    )
                name = source.get("name")
                if isinstance(name, str) and name.strip():
                    if name in seen:
                        errors.append(
                            f"ingestion source name {name!r} is used twice"
                        )
                    seen.add(name)

    isolation = _check_section(data, "isolation", _ISOLATION_KEYS, errors)
    _check_text(isolation, "verified_by", "isolation.verified_by", errors)
    _check_text(isolation, "verified_at", "isolation.verified_at", errors)
    checks = isolation.get("checks")
    if checks is not None:
        if not isinstance(checks, dict):
            errors.append("isolation.checks must be an object of true/false")
        else:
            for key, value in checks.items():
                if key not in REQUIRED_ISOLATION_CHECKS:
                    errors.append(
                        f"unknown isolation check {key!r}; required checks "
                        "are " + ", ".join(REQUIRED_ISOLATION_CHECKS)
                    )
                elif not isinstance(value, bool):
                    errors.append(f"isolation.checks.{key} must be true or false")

    security = _check_section(data, "security", _SECURITY_KEYS, errors)
    for key in ("tls_cert_path", "tls_key_path", "tls_ca_path"):
        _check_text(security, key, f"security.{key}", errors)
    _check_bool(security, "require_tls", "security.require_tls", errors)
    if bool(security.get("tls_cert_path")) != bool(
        security.get("tls_key_path")
    ):
        errors.append(
            "security.tls_cert_path and security.tls_key_path must be "
            "set together"
        )
    roles = security.get("mfa_required_roles")
    if roles is not None:
        if not isinstance(roles, list) or any(
            role not in USER_ROLE_NAMES for role in roles
        ):
            errors.append(
                "security.mfa_required_roles must be a list using "
                + ", ".join(USER_ROLE_NAMES)
            )
    for key, low, high in (
        ("session_idle_minutes", 5, 480),
        ("session_absolute_hours", 1, 72),
    ):
        value = security.get(key)
        if value is not None and (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not low <= value <= high
        ):
            errors.append(
                f"security.{key} must be a whole number from "
                f"{low} to {high}"
            )
    return errors


def _valid_host(host: str) -> bool:
    text = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return bool(_HOSTNAME.match(text))


def is_loopback_host(host: Any) -> bool:
    """True only for localhost / loopback addresses (not 0.0.0.0)."""
    if not isinstance(host, str) or not host.strip():
        return False
    text = host.strip()
    if text.lower() == "localhost":
        return True
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


def load_config_file(path: str | Path) -> dict:
    """Read a JSON lab config file; plain-English errors."""
    config_path = Path(path)
    try:
        text = config_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise LabConfigError(
            [f"lab config file not found: {config_path}"]
        ) from None
    except OSError as exc:
        raise LabConfigError(
            [f"cannot read lab config file {config_path}: {exc.strerror}"]
        ) from None
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LabConfigError(
            [f"{config_path} is not valid JSON (line {exc.lineno}: {exc.msg})"]
        ) from None
    if not isinstance(data, dict):
        raise LabConfigError([f"{config_path} must contain a JSON object"])
    return data


def resolve_config(
    cli_mode: str | None = None,
    config_path: str | Path | None = None,
    environ: Mapping[str, str] | None = None,
    config_data: Mapping[str, Any] | None = None,
) -> LabConfig:
    """Resolve mode and settings: CLI > SOC_MODE > config file > default.

    A config path named by argument or ``SOC_CONFIG`` must exist.
    With no path anywhere, development defaults are used.
    """
    env = os.environ if environ is None else environ
    path_text: str | None = None
    if config_data is not None:
        data: Mapping[str, Any] = config_data
    else:
        chosen = config_path or env.get(CONFIG_ENV) or None
        if chosen:
            path_text = str(chosen)
            data = load_config_file(chosen)
        else:
            data = {}

    mode: str | None = None
    source = "default"
    if cli_mode is not None and str(cli_mode).strip():
        mode = str(cli_mode).strip().lower()
        source = "command line"
    elif env.get(MODE_ENV, "").strip():
        mode = env[MODE_ENV].strip().lower()
        source = f"{MODE_ENV} environment variable"
    elif data.get("mode"):
        mode = data["mode"]
        source = "config file"
    if mode is not None and mode not in MODES:
        raise LabConfigError([
            f"mode {mode!r} (from {source}) is not valid; use "
            "'development' or 'laboratory'"
        ])
    return LabConfig.from_dict(
        data, mode=mode, config_path=path_text, mode_source=source
    )


# Friendly aliases for callers wiring this in.
resolve_lab_config = resolve_config
load_lab_config = resolve_config


def password_policy_errors(
    password: Any, username: str | None = None
) -> list[str]:
    """Laboratory password rules; empty list means acceptable."""
    errors: list[str] = []
    if not isinstance(password, str) or not password:
        return ["password must not be empty"]
    if len(password) < 14:
        errors.append("password must be at least 14 characters long")
    if not any(char.isupper() for char in password):
        errors.append("password must contain an upper-case letter")
    if not any(char.islower() for char in password):
        errors.append("password must contain a lower-case letter")
    if not any(char.isdigit() for char in password):
        errors.append("password must contain a digit")
    if not any(not char.isalnum() for char in password):
        errors.append("password must contain a symbol such as ! or #")
    if password in DEMO_CREDENTIALS.values():
        errors.append(
            "password is a public demo password; choose a different one"
        )
    if username and len(username.strip()) >= 3:
        if username.strip().lower() in password.lower():
            errors.append("password must not contain the username")
    return errors


def assert_lab_allows_synthetic(mode: Any) -> None:
    """Raise in laboratory mode: synthetic/demo data is not allowed."""
    value = getattr(mode, "mode", mode)
    if value == LABORATORY:
        raise ValueError(
            "synthetic or demo data is not allowed in laboratory mode"
        )


# Markers that make a record training/demo material rather than
# operational lab evidence. A genuine exercise record is NOT
# training contamination merely for belonging to an exercise;
# synthetic/demo/mock provenance is.
_TRAINING_SOURCES = {"synthetic", "demo", "mock", "training"}
_TRAINING_FLAGS = ("synthetic", "demo", "mock", "training_data",
                   "is_training", "demo_data")


def is_training_record(record: Any) -> bool:
    """True when a record is synthetic/demo/mock training material."""
    if not isinstance(record, dict):
        return False
    if any(record.get(flag) is True for flag in _TRAINING_FLAGS):
        return True
    for field in ("source", "provenance", "data_class", "origin"):
        value = record.get(field)
        if isinstance(value, str) and value.strip().lower() in _TRAINING_SOURCES:
            return True
    return False


def partition_training_records(
    records: Any,
) -> tuple[list, list]:
    """Split records into (operational, training) preserving order.

    Non-dict entries are treated as operational here so callers'
    own validation reports them; they are never silently dropped.
    """
    operational, training = [], []
    for record in records or []:
        (training if is_training_record(record) else operational).append(record)
    return operational, training


def operational_records(records: Any, mode: Any) -> list:
    """Records usable by an operational query in ``mode``.

    In laboratory mode training/synthetic/demo records are
    *rejected* (ValueError naming their IDs) rather than silently
    filtered, so contamination of a lab query is visible and the
    caller must fix the query/source. In development mode records
    pass through unchanged. Server/query code should route lab
    operational results through this helper.
    """
    items = list(records or [])
    value = getattr(mode, "mode", mode)
    if value != LABORATORY:
        return items
    _operational, training = partition_training_records(items)
    if training:
        ids = [
            str(r.get("event_id") or r.get("alert_id")
                or r.get("incident_id") or r.get("id") or "?")
            for r in training[:20]
        ]
        raise ValueError(
            f"laboratory operational query rejected "
            f"{len(training)} training/synthetic/demo record(s) "
            f"({', '.join(ids)}); training material must not "
            "contaminate laboratory operational results"
        )
    return items


def _demo_credential_errors(
    platform: Any,
    usernames: set[str],
    demo_checker: Callable[[str, str], bool] | None,
) -> list[str]:
    """Demo users still on their public demo passwords, if detectable."""
    has_demo = getattr(platform, "has_demo_credentials", None)
    if callable(has_demo):
        try:
            result = has_demo()
        except Exception:
            result = None
        if result:
            if isinstance(result, (list, tuple, set)):
                names = ", ".join(sorted(str(name) for name in result))
                return [
                    "demo user(s) still use public demo passwords: "
                    f"{names}; change the passwords or delete the users "
                    "before laboratory mode"
                ]
            return [
                "demo users still use public demo passwords; change the "
                "passwords or delete the users before laboratory mode"
            ]
        if result is False or result == []:
            return []
    verify = getattr(platform, "verify_password", None)
    checker = demo_checker or (verify if callable(verify) else None)
    if checker is not None:
        offenders = []
        for username, password in DEMO_CREDENTIALS.items():
            if username not in usernames:
                continue
            try:
                if checker(username, password):
                    offenders.append(username)
            except Exception:
                continue
        if offenders:
            return [
                "demo user(s) still use public demo passwords: "
                + ", ".join(sorted(offenders))
                + "; change the passwords or delete the users before "
                "laboratory mode"
            ]
        return []
    # No way to verify passwords: demo usernames plus the demo-data
    # setting is treated as demo credentials still being present.
    present = sorted(usernames & set(DEMO_CREDENTIALS))
    demo_setting = False
    get_setting = getattr(platform, "get_setting", None)
    if callable(get_setting):
        try:
            demo_setting = bool(get_setting("demo_data", False))
        except Exception:
            demo_setting = False
    if present and demo_setting:
        return [
            "demo user(s) are present with demo data switched on: "
            + ", ".join(present)
            + "; remove the demo users or change their passwords and "
            "clear demo data before laboratory mode"
        ]
    return []


def lab_start_errors(
    platform: Any,
    config: LabConfig,
    host: str | None = None,
    demo_checker: Callable[[str, str], bool] | None = None,
) -> list[str]:
    """Reasons laboratory mode must not start; empty list means go.

    ``platform`` is duck-typed: ``list_users()`` and ``get_setting()``
    are used when present, plus ``has_demo_credentials()`` or
    ``verify_password(username, password)`` when the platform grows
    them. ``demo_checker(username, password) -> bool`` may be passed
    instead. In development mode this always returns ``[]``.
    """
    if config is None or config.mode != LABORATORY:
        return []
    errors: list[str] = []
    bind_host = host if host is not None else config.bind_host

    users: list[dict] = []
    if platform is None:
        errors.append(
            "the platform database is not available, so users cannot "
            "be checked before laboratory mode"
        )
    else:
        list_users = getattr(platform, "list_users", None)
        if callable(list_users):
            try:
                users = list(list_users() or [])
            except Exception as exc:  # never crash the start check
                errors.append(f"could not list users to check them: {exc}")
        usernames = {
            str(user.get("username"))
            for user in users
            if isinstance(user, dict) and user.get("username")
        }
        errors.extend(
            _demo_credential_errors(platform, usernames, demo_checker)
        )
        if not any(
            isinstance(user, dict) and user.get("role") == "admin"
            for user in users
        ):
            errors.append(
                "no admin user exists; create an admin user with a "
                "strong password before laboratory mode"
            )
        get_setting = getattr(platform, "get_setting", None)
        if callable(get_setting):
            for key in ("demo_data", "synthetic_data"):
                try:
                    value = get_setting(key, False)
                except Exception:
                    value = False
                if value:
                    errors.append(
                        f"the {key} setting is switched on; synthetic "
                        "or demo data is not allowed in laboratory mode"
                    )

    isolation_problems = config.isolation.problems()
    errors.extend(isolation_problems)

    if not is_loopback_host(bind_host):
        if not config.allow_remote_management:
            errors.append(
                f"bind host {bind_host!r} is not loopback and "
                "allow_remote_management is not switched on; keep the "
                "management interface on loopback or explicitly allow "
                "remote management"
            )
        elif isolation_problems:
            errors.append(
                f"bind host {bind_host!r} is not loopback, so remote "
                "management needs a complete isolation attestation first"
            )
        if config.allow_remote_management and not (
                config.security.tls_cert_path
                and config.security.tls_key_path
                and config.security.require_tls):
            errors.append(
                "remote management in laboratory mode needs TLS: "
                "set security.tls_cert_path, security.tls_key_path "
                "and security.require_tls=true, so passwords and "
                "session cookies are not sent in clear text"
            )

    if config.security.require_tls and not (
            config.security.tls_cert_path
            and config.security.tls_key_path):
        errors.append(
            "security.require_tls is true but no TLS certificate/key "
            "is configured"
        )
    if not config.proxmox.verify_tls:
        errors.append(
            "proxmox.verify_tls is false; TLS verification must stay "
            "on in laboratory mode (use ca_bundle for a lab CA)"
        )
    if config.proxmox.allow_insecure_dev:
        errors.append(
            "proxmox.allow_insecure_dev is switched on; remove it for "
            "laboratory mode"
        )
    if not config.wazuh.verify_tls:
        errors.append(
            "wazuh.verify_tls is false; TLS verification must stay on "
            "in laboratory mode (use ca_bundle for a lab CA)"
        )
    for source in config.ingestion.sources:
        if source.synthetic:
            errors.append(
                f"ingestion source {source.name!r} is marked synthetic; "
                "synthetic sources are not allowed in laboratory mode"
            )
    return errors
