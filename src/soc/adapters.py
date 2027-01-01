"""Build the real-service adapters for the resolved mode.

:func:`build_adapters` turns a :class:`soc.mode.LabConfig` into
working objects -- Proxmox client + approval-gated operations,
Wazuh client, log ingestion service -- resolving secrets from the
environment variables named in the config.

Labelling rules (the point of the exercise):

- Development mode, service not configured: the adapter is ``None``
  and health says ``not_connected`` with ``mock: true``, labelled as
  a development placeholder. Nothing pretends to be connected.
- Laboratory mode, service not configured or secret missing: the
  adapter is ``None`` and health says ``unavailable`` with
  ``mock: false`` and the reason. Laboratory mode never falls back
  to a mock.
- Configured but broken (bad host, missing secret, insecure TLS in
  the laboratory): construction failures become an ``unavailable``
  health entry with the reason, not a crash and not a mock.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Mapping

from .ingest import load_role_map
from .ingestion_service import IngestionService
from .mode import LABORATORY, LabConfig
from .proxmox import ProxmoxClient, ProxmoxOperations
from .wazuh import WazuhClient


class Adapters(dict):
    """Adapter bundle usable as a dict or via attributes.

    Keys/attributes: ``mode``, ``config``, ``proxmox`` (client or
    None), ``proxmox_ops``, ``wazuh`` (client or None),
    ``ingestion`` (service or None), ``reasons`` (why anything is
    unavailable), and ``health`` (the bound health method).
    """

    def __init__(self, config: LabConfig) -> None:
        super().__init__()
        self.config = config
        self.mode = config.mode
        self.proxmox: ProxmoxClient | None = None
        self.proxmox_ops: ProxmoxOperations | None = None
        self.wazuh: WazuhClient | None = None
        self.ingestion: IngestionService | None = None
        self.reasons: dict[str, str] = {}
        self._sync()

    def _sync(self) -> None:
        self.update({
            "mode": self.mode,
            "config": self.config,
            "proxmox": self.proxmox,
            "proxmox_ops": self.proxmox_ops,
            "wazuh": self.wazuh,
            "ingestion": self.ingestion,
            "reasons": self.reasons,
            "health": self.health,
        })

    @property
    def is_laboratory(self) -> bool:
        return self.mode == LABORATORY

    def _unconfigured_entry(self, name: str, what: str) -> dict:
        reason = self.reasons.get(name, f"{what} is not configured.")
        if self.is_laboratory:
            return {
                "name": name,
                "status": "unavailable",
                "detail": reason,
                "mock": False,
                "connected": False,
                "configured": False,
            }
        return {
            "name": name,
            "status": "not_connected",
            "detail": (
                reason
                + " Development mode: this is a labelled mock / "
                "not-connected placeholder, not a real connection."
            ),
            "mock": True,
            "connected": False,
            "configured": False,
        }

    def _broken_entry(self, name: str) -> dict:
        return {
            "name": name,
            "status": "unavailable",
            "detail": self.reasons.get(name, f"{name} is unavailable."),
            "mock": False,
            "connected": False,
            "configured": True,
        }

    def health(self) -> dict:
        """Aggregate health. Configured clients are really checked."""
        entries: dict[str, dict] = {}
        if self.proxmox is not None:
            entry = self.proxmox.health()
            entry["configured"] = True
            entries["proxmox"] = entry
        elif self.config.proxmox.configured:
            entries["proxmox"] = self._broken_entry("proxmox")
        else:
            entries["proxmox"] = self._unconfigured_entry(
                "proxmox", "Proxmox"
            )
        if self.wazuh is not None:
            entry = self.wazuh.health()
            entry["configured"] = True
            entries["wazuh"] = entry
        elif self.config.wazuh.configured:
            entries["wazuh"] = self._broken_entry("wazuh")
        else:
            entries["wazuh"] = self._unconfigured_entry("wazuh", "Wazuh")
        if self.ingestion is not None:
            entry = self.ingestion.health()
            entry["configured"] = True
            entries["ingestion"] = entry
        elif self.config.ingestion.sources:
            entries["ingestion"] = self._broken_entry("ingestion")
        else:
            entries["ingestion"] = self._unconfigured_entry(
                "ingestion", "Log ingestion"
            )
        statuses = [entry["status"] for entry in entries.values()]
        if all(status == "healthy" for status in statuses):
            overall = "healthy"
        elif any(status in ("healthy", "degraded", "stale")
                 for status in statuses):
            # Partial evidence is degraded, never healthy.
            overall = "degraded"
        elif any(status == "unknown" for status in statuses):
            overall = "unknown"
        elif self.is_laboratory:
            overall = "down"
        else:
            overall = "not_connected"
        return {
            "mode": self.mode,
            "status": overall,
            "mock": any(entry["mock"] for entry in entries.values()),
            "services": entries,
            # Flat list too, matching platform.check_health() shape.
            "health": list(entries.values()),
        }

    def summary(self) -> dict:
        """Configuration summary without touching the network."""
        return {
            "mode": self.mode,
            "proxmox": {
                "configured": self.config.proxmox.configured,
                "available": self.proxmox is not None,
                "reason": self.reasons.get("proxmox"),
            },
            "wazuh": {
                "configured": self.config.wazuh.configured,
                "available": self.wazuh is not None,
                "reason": self.reasons.get("wazuh"),
            },
            "ingestion": {
                "configured": bool(self.config.ingestion.sources),
                "available": self.ingestion is not None,
                "sources": [
                    source.name
                    for source in self.config.ingestion.sources
                ],
                "reason": self.reasons.get("ingestion"),
            },
        }

    def close(self) -> None:
        if self.ingestion is not None:
            self.ingestion.close()
        if self.proxmox_ops is not None:
            self.proxmox_ops.close()


def _env_value(environ: Mapping[str, str], name: str) -> str | None:
    value = environ.get(name)
    return value if value else None


def build_adapters(
    config: LabConfig,
    db_path: str | Path,
    platform: Any = None,
    store: Any = None,
    environ: Mapping[str, str] | None = None,
    proxmox_transport: Any = None,
    wazuh_transport: Any = None,
    role_map_provider: Any = None,
    correlation: Any = True,
) -> Adapters:
    """Create adapters for ``config``; failures become reasons.

    ``db_path`` is the shared platform database (operation and
    ingestion tables live beside the platform tables). ``store`` is
    the event store ingestion writes to. Transports are injectable
    for tests; production uses real HTTPS.
    """
    env = os.environ if environ is None else environ
    adapters = Adapters(config)
    laboratory = config.is_laboratory

    # -- Proxmox -----------------------------------------------------
    proxmox_config = config.proxmox
    if not proxmox_config.configured:
        adapters.reasons["proxmox"] = (
            "Proxmox is not configured (proxmox.base_url is not set)."
        )
    else:
        token = _env_value(env, proxmox_config.token_env)
        if not token:
            adapters.reasons["proxmox"] = (
                "Proxmox API token is missing: environment variable "
                f"{proxmox_config.token_env} is not set."
            )
        elif laboratory and not proxmox_config.verify_tls:
            adapters.reasons["proxmox"] = (
                "proxmox.verify_tls is false; insecure TLS is refused "
                "in laboratory mode."
            )
        else:
            try:
                adapters.proxmox = ProxmoxClient(
                    proxmox_config.base_url,
                    token,
                    node=proxmox_config.node,
                    ca_bundle=proxmox_config.ca_bundle,
                    verify_tls=proxmox_config.verify_tls,
                    transport=proxmox_transport,
                    allow_insecure=(
                        not laboratory
                        and proxmox_config.allow_insecure_dev
                    ),
                )
            except Exception as exc:
                adapters.reasons["proxmox"] = (
                    f"Proxmox client could not be created: {exc}"
                )
    adapters.proxmox_ops = ProxmoxOperations(
        db_path, adapters.proxmox, platform=platform
    )

    # -- Wazuh --------------------------------------------------------
    wazuh_config = config.wazuh
    if not wazuh_config.configured:
        adapters.reasons["wazuh"] = (
            "Wazuh is not configured (wazuh.base_url is not set)."
        )
    else:
        token = _env_value(env, wazuh_config.token_env)
        password = _env_value(env, wazuh_config.password_env)
        if laboratory and not wazuh_config.verify_tls:
            adapters.reasons["wazuh"] = (
                "wazuh.verify_tls is false; insecure TLS is refused "
                "in laboratory mode."
            )
        elif not token and not (wazuh_config.username and password):
            adapters.reasons["wazuh"] = (
                "Wazuh credentials are missing: set environment "
                f"variable {wazuh_config.token_env}, or set "
                "wazuh.username in the config and environment "
                f"variable {wazuh_config.password_env}."
            )
        else:
            try:
                adapters.wazuh = WazuhClient(
                    wazuh_config.base_url,
                    username=wazuh_config.username,
                    password=password,
                    token=token,
                    ca_bundle=wazuh_config.ca_bundle,
                    verify_tls=wazuh_config.verify_tls,
                    transport=wazuh_transport,
                    # Development only: an explicit verify_tls=false
                    # in a dev config is the operator's dev choice.
                    allow_insecure=not laboratory,
                )
            except Exception as exc:
                adapters.reasons["wazuh"] = (
                    f"Wazuh client could not be created: {exc}"
                )

    # -- Ingestion ------------------------------------------------------
    ingestion_config = config.ingestion
    if not ingestion_config.sources:
        adapters.reasons["ingestion"] = (
            "No ingestion sources are configured "
            "(ingestion.sources is empty)."
        )
    elif store is None:
        adapters.reasons["ingestion"] = (
            "Ingestion sources are configured but no event store was "
            "provided, so ingestion cannot run."
        )
    else:
        base_role_map = dict(ingestion_config.role_map)
        if ingestion_config.role_map_path:
            try:
                base_role_map.update(
                    load_role_map(ingestion_config.role_map_path)
                )
            except Exception as exc:
                adapters.reasons["ingestion"] = (
                    f"role map could not be loaded: {exc} Records "
                    "whose machine cannot be mapped to a role will "
                    "be rejected."
                )
        if role_map_provider is None:
            def role_map_provider(instance_id: str) -> dict:
                merged = dict(base_role_map)
                role_map = getattr(platform, "role_map", None)
                if callable(role_map):
                    try:
                        merged.update(role_map(instance_id) or {})
                    except Exception:
                        pass
                return merged

        try:
            adapters.ingestion = IngestionService(
                db_path,
                store,
                list(ingestion_config.sources),
                mode=config.mode,
                role_map_provider=role_map_provider,
                correlation=correlation,
                default_instance_id=config.instance_id,
                default_exercise_id=config.exercise_id,
            )
        except Exception as exc:
            adapters.reasons["ingestion"] = (
                f"Ingestion service could not be created: {exc}"
            )

    adapters._sync()
    return adapters
