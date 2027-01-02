"""Real Proxmox VE client with human-approved state changes.

Two layers:

- :class:`ProxmoxClient` talks HTTPS to one Proxmox host using an
  API token. Read methods are direct. The transport is injectable
  (``transport(method, url, headers, body) -> (status, headers,
  body)``) so tests use a fake and never touch a network.
- :class:`ProxmoxOperations` records every state-changing action as
  a request that a *second* person must approve before it executes,
  mirroring the response workflow. Approving executes through the
  client and records the result or the error.

Safety rules:

- HTTPS only. TLS verification is on unless the caller explicitly
  passes ``allow_insecure=True`` (development only; laboratory mode
  refuses it in :mod:`soc.mode`).
- The host must be loopback/private, a ``.local``/``.lan``/
  ``.internal`` name, or explicitly allowlisted -- this stops the
  config being pointed at a public address (SSRF guard). Link-local
  addresses are refused even though they are not public.
- The API token is sent only in the ``Authorization`` header. It is
  kept out of ``repr``, error messages and stored records; server
  error text is sanitized before it is shown.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import sqlite3
import ssl
import threading
import time
import uuid
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from typing import Any, Callable

Transport = Callable[
    [str, str, dict, bytes], "tuple[int, dict, bytes]"
]

MAX_RESPONSE_BYTES = 4 * 1024 * 1024
_LOCAL_SUFFIXES = (".local", ".lan", ".internal")
_HTTPS_URL = re.compile(
    r"^https://(\[[^\]]+\]|[^/:?#@\s]+)(?::(\d{1,5}))?(/[^#\s]*)?$",
    re.IGNORECASE,
)
_NODE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_VM_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
_SNAPSHOT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$")

# VM config keys a create request may set. Anything else -- above all
# passwords -- is refused rather than forwarded.
VM_CONFIG_KEYS = {
    "name", "cores", "sockets", "memory", "ostype", "bios", "machine",
    "cpu", "vga", "boot", "onboot", "agent", "description", "serial0",
    "scsi0", "scsihw", "ide2", "sata0", "virtio0",
    "net0", "net1", "net2", "net3", "ipconfig0", "ciuser", "sshkeys",
    "template", "protection", "tablet", "kvm", "numa", "hotplug",
}


class ProxmoxError(Exception):
    """A Proxmox request failed. Messages never contain the token."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class ProxmoxAuthError(ProxmoxError):
    """HTTP 401/403: the API token was refused."""


class ProxmoxNotFound(ProxmoxError):
    """HTTP 404: the node, VM, snapshot or task does not exist."""


class ProxmoxUnavailable(ProxmoxError):
    """The host could not be reached, or a task did not finish."""


class ProxmoxValidationError(ValueError):
    """A request was refused locally before anything was sent."""


def sanitize_secret_text(text: Any, secrets: tuple[str, ...] = ()) -> str:
    """Server text made safe to show: secrets removed, length capped."""
    cleaned = str(text or "")
    for secret in secrets:
        if secret:
            cleaned = cleaned.replace(secret, "[redacted]")
            # A server may echo the secret percent-encoded.
            encoded = _quote(secret)
            if encoded != secret:
                cleaned = cleaned.replace(encoded, "[redacted]")
            # Also the secret half of "user@realm!id=secret".
            if "=" in secret:
                tail = secret.rsplit("=", 1)[-1]
                if len(tail) >= 4:
                    cleaned = cleaned.replace(tail, "[redacted]")
                    cleaned = cleaned.replace(
                        _quote(tail), "[redacted]"
                    )
    cleaned = "".join(
        char if char >= " " or char in "\n\t" else " " for char in cleaned
    ).strip()
    if len(cleaned) > 300:
        cleaned = cleaned[:300].rstrip() + "..."
    return cleaned


def _host_allowed(host: str, allowlist: tuple[str, ...]) -> bool:
    lowered = host.lower()
    if lowered in {entry.lower() for entry in allowlist}:
        return True
    if lowered == "localhost" or lowered.endswith(_LOCAL_SUFFIXES):
        return True
    text = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    if address.is_unspecified or address.is_multicast or address.is_link_local:
        return False
    # Explicit lab ranges only. ipaddress.is_private also covers
    # documentation/reserved/CGNAT space (192.0.2.0/24, 240.0.0.0/4,
    # 100.64.0.0/10, ...), which is not a lab LAN and must not pass
    # the SSRF guard just for being non-global.
    lab_networks = (
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("::1/128"),
        ipaddress.ip_network("fc00::/7"),
    )
    return any(
        address.version == network.version and address in network
        for network in lab_networks
    )


def parse_lab_https_url(
    base_url: Any,
    *,
    service: str = "service",
    allowlist: tuple[str, ...] = (),
) -> tuple[str, int, str]:
    """Validate an HTTPS base URL; return (host, port, path prefix).

    Shared by the Proxmox and Wazuh clients so both enforce the same
    SSRF guard. Raises :class:`ValueError` with a plain-English
    reason.
    """
    if not isinstance(base_url, str) or not base_url.strip():
        raise ValueError(f"{service} base_url must be non-empty text")
    url = base_url.strip()
    if url.lower().startswith("http://"):
        raise ValueError(
            f"{service} base_url must use https:// ; plain http is refused"
        )
    if "?" in url or "#" in url:
        raise ValueError(
            f"{service} base_url must not contain a query or fragment"
        )
    match = _HTTPS_URL.match(url)
    if match is None:
        raise ValueError(
            f"{service} base_url {url!r} is not a valid https URL "
            "(expected https://host[:port][/path], no userinfo, query "
            "or fragment)"
        )
    host = match.group(1)
    port = int(match.group(2)) if match.group(2) else 443
    if not 1 <= port <= 65535:
        raise ValueError(f"{service} base_url port {port} is invalid")
    if not _host_allowed(host, allowlist):
        raise ValueError(
            f"{service} host {host!r} is not a loopback/private lab "
            "address or a .local/.lan/.internal name; refusing to "
            "connect to it (add it to the allowlist only if it is "
            "really the lab service)"
        )
    path = (match.group(3) or "").rstrip("/")
    return host, port, path


def make_https_transport(
    *,
    timeout: float = 10.0,
    ca_bundle: str | None = None,
    verify_tls: bool = True,
) -> Transport:
    """Default transport: http.client over TLS with verification."""
    if verify_tls:
        context = ssl.create_default_context(cafile=ca_bundle)
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    def transport(
        method: str, url: str, headers: dict, body: bytes
    ) -> tuple[int, dict, bytes]:
        match = _HTTPS_URL.match(url)
        if match is None:  # pragma: no cover - client builds the URL
            raise ConnectionError("internal error: malformed request URL")
        host = match.group(1)
        port = int(match.group(2)) if match.group(2) else 443
        path = match.group(3) or "/"
        connect_host = (
            host[1:-1] if host.startswith("[") and host.endswith("]") else host
        )
        sent_headers = dict(headers)
        if ":" in connect_host and "Host" not in sent_headers:
            sent_headers["Host"] = f"[{connect_host}]:{port}"
        connection = http.client.HTTPSConnection(
            connect_host, port, timeout=timeout, context=context
        )
        try:
            connection.request(method, path, body=body, headers=sent_headers)
            response = connection.getresponse()
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise ConnectionError("response was larger than 4 MB")
            return response.status, dict(response.getheaders()), raw
        finally:
            connection.close()

    return transport


def _quote(value: Any, safe: str = "") -> str:
    """Percent-encode text for a path segment or form value."""
    allowed = (
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
        "0123456789-._~" + safe
    )
    parts = []
    for byte in str(value).encode("utf-8"):
        char = chr(byte)
        parts.append(char if char in allowed else f"%{byte:02X}")
    return "".join(parts)


def _form_body(params: dict[str, Any]) -> bytes:
    pairs = []
    for key, value in params.items():
        if value is None:
            continue
        if isinstance(value, bool):
            value = 1 if value else 0
        pairs.append(f"{_quote(key)}={_quote(value)}")
    return "&".join(pairs).encode("utf-8")


def _validate_vmid(vmid: Any, label: str = "vmid") -> int:
    if isinstance(vmid, bool) or not isinstance(vmid, int):
        raise ProxmoxValidationError(f"{label} must be a whole number")
    if not 100 <= vmid <= 999999:
        raise ProxmoxValidationError(
            f"{label} must be from 100 to 999999 (got {vmid})"
        )
    return vmid


def _validate_node(node: Any) -> str:
    if not isinstance(node, str) or not _NODE_NAME.match(node.strip()):
        raise ProxmoxValidationError(
            "node must be a Proxmox node name (letters, digits, dots, "
            "dashes and underscores)"
        )
    return node.strip()


def _validate_snapshot_name(name: Any) -> str:
    if not isinstance(name, str) or not _SNAPSHOT_NAME.match(name):
        raise ProxmoxValidationError(
            "snapshot name must start with a letter or digit and use "
            "only letters, digits, dashes and underscores (up to 40 "
            "characters)"
        )
    return name


def _validate_vm_config(config: Any) -> dict[str, Any]:
    if not isinstance(config, dict) or not config:
        raise ProxmoxValidationError("VM config must be a non-empty object")
    cleaned: dict[str, Any] = {}
    for key, value in config.items():
        if key not in VM_CONFIG_KEYS:
            raise ProxmoxValidationError(
                f"VM config key {key!r} is not allowed; allowed keys "
                "are " + ", ".join(sorted(VM_CONFIG_KEYS))
            )
        if isinstance(value, bool) or isinstance(value, int):
            cleaned[key] = value
        elif isinstance(value, str):
            if len(value) > 1024 or any(
                ord(char) < 32 for char in value
            ):
                raise ProxmoxValidationError(
                    f"VM config {key} must be plain text up to 1024 "
                    "characters"
                )
            cleaned[key] = value
        else:
            raise ProxmoxValidationError(
                f"VM config {key} must be text, a whole number or "
                "true/false"
            )
    if "name" in cleaned and not _VM_NAME.match(str(cleaned["name"])):
        raise ProxmoxValidationError(
            "VM name must use letters, digits, dots and dashes and "
            "start with a letter or digit"
        )
    for key, low, high in (("cores", 1, 64), ("sockets", 1, 8),
                           ("memory", 128, 1048576)):
        value = cleaned.get(key)
        if value is not None and (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not low <= value <= high
        ):
            raise ProxmoxValidationError(
                f"VM config {key} must be a whole number from {low} "
                f"to {high}"
            )
    return cleaned


def _bytes_to_mb(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return int(value // (1024 * 1024))


def _bytes_to_gb(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return round(value / (1024 ** 3), 2)


def _vm_resources(status: dict, vmid: int) -> dict:
    state = str(status.get("status") or "unknown").lower()
    if state not in ("running", "stopped", "paused", "suspended"):
        state = "unknown"
    maxmem = status.get("maxmem")
    maxdisk = status.get("maxdisk")
    return {
        "vmid": vmid,
        "name": status.get("name"),
        "state": state,
        "cpu_cores": status.get("cpus"),
        "cpu_usage": status.get("cpu"),
        "memory_mb": _bytes_to_mb(maxmem),
        "memory_used_mb": _bytes_to_mb(status.get("mem")),
        "disk_gb": _bytes_to_gb(maxdisk),
        "uptime_seconds": status.get("uptime"),
        "mock": False,
    }


class ProxmoxClient:
    """HTTPS client for one Proxmox VE host (API token auth)."""

    name = "proxmox"
    mock = False

    def __init__(
        self,
        base_url: str,
        token: str,
        node: str | None = None,
        ca_bundle: str | None = None,
        verify_tls: bool = True,
        timeout: float = 10.0,
        transport: Transport | None = None,
        allow_insecure: bool = False,
        allowlist: tuple[str, ...] = (),
    ) -> None:
        host, port, path = parse_lab_https_url(
            base_url, service="proxmox", allowlist=tuple(allowlist)
        )
        if not isinstance(token, str) or not token.strip():
            raise ProxmoxValidationError(
                "proxmox API token is missing; set it through the "
                "environment variable named in the config"
            )
        token = token.strip()
        if any(char.isspace() or ord(char) < 32 for char in token):
            raise ProxmoxValidationError(
                "proxmox API token must not contain spaces"
            )
        if token.lower().startswith("pveapitoken="):
            token = token[len("PVEAPIToken="):]
        if not verify_tls and not allow_insecure:
            raise ProxmoxValidationError(
                "verify_tls=False is refused unless allow_insecure=True "
                "is passed explicitly (development only, never in the "
                "laboratory)"
            )
        if ca_bundle and not Path(ca_bundle).is_file():
            raise ProxmoxValidationError(
                f"proxmox ca_bundle file not found: {ca_bundle}"
            )
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or timeout <= 0
        ):
            raise ProxmoxValidationError(
                "timeout must be a number of seconds above zero"
            )
        self.host = host
        self.port = port
        prefix = path if path.endswith("/api2/json") else path + "/api2/json"
        self.base_url = f"https://{host}:{port}{prefix}"
        self.node = _validate_node(node) if node else None
        self.verify_tls = bool(verify_tls)
        self.timeout = float(timeout)
        self._token = token
        self._transport = transport or make_https_transport(
            timeout=self.timeout,
            ca_bundle=ca_bundle,
            verify_tls=self.verify_tls,
        )

    def __repr__(self) -> str:
        return (
            f"ProxmoxClient(base_url={self.base_url!r}, "
            f"node={self.node!r}, verify_tls={self.verify_tls})"
        )

    # -- request plumbing ------------------------------------------

    def _request(
        self, method: str, path: str, params: dict | None = None
    ) -> Any:
        url = self.base_url + path
        headers = {
            "Authorization": f"PVEAPIToken={self._token}",
            "Accept": "application/json",
        }
        body = b""
        if params:
            body = _form_body(params)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        try:
            status, _headers, raw = self._transport(method, url, headers, body)
        except (TimeoutError, ConnectionError, OSError, ssl.SSLError) as exc:
            raise ProxmoxUnavailable(
                "could not reach Proxmox at "
                f"https://{self.host}:{self.port}: "
                + sanitize_secret_text(exc, (self._token,))
            ) from None
        text = raw.decode("utf-8", errors="replace") if raw else ""
        if status in (401, 403):
            raise ProxmoxAuthError(
                "Proxmox refused the API token (HTTP "
                f"{status}); check the token and its permissions",
                status=status,
            )
        if status == 404:
            raise ProxmoxNotFound(
                "Proxmox reported not found (HTTP 404) for "
                f"{method} {path}",
                status=status,
            )
        if status >= 400:
            detail = ""
            try:
                parsed = json.loads(text) if text else {}
                if isinstance(parsed, dict):
                    detail = str(
                        parsed.get("message") or parsed.get("errors") or ""
                    )
            except json.JSONDecodeError:
                detail = text
            message = f"Proxmox returned HTTP {status} for {method} {path}"
            detail = sanitize_secret_text(detail, (self._token,))
            if detail:
                message += f": {detail}"
            raise ProxmoxError(message, status=status)
        if not text.strip():
            return None
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            raise ProxmoxError(
                f"Proxmox reply to {method} {path} was not valid JSON",
                status=status,
            ) from None
        if isinstance(parsed, dict) and "data" in parsed:
            return parsed["data"]
        return parsed

    def _node(self, node: str | None) -> str:
        chosen = node if node is not None else self.node
        if not chosen:
            raise ProxmoxValidationError(
                "a Proxmox node name is required (set proxmox.node in "
                "the config or pass node=)"
            )
        return _validate_node(chosen)

    def _vm_path(self, node: str | None, vmid: Any) -> str:
        return (
            f"/nodes/{_quote(self._node(node))}"
            f"/qemu/{_validate_vmid(vmid)}"
        )

    # -- read methods ----------------------------------------------

    def version(self) -> Any:
        return self._request("GET", "/version")

    def nodes(self) -> Any:
        return self._request("GET", "/nodes")

    def node_status(self, node: str | None = None) -> Any:
        return self._request(
            "GET", f"/nodes/{_quote(self._node(node))}/status"
        )

    def list_vms(self, node: str | None = None) -> Any:
        return self._request(
            "GET", f"/nodes/{_quote(self._node(node))}/qemu"
        )

    def vm_status(self, node: str | None, vmid: int) -> Any:
        return self._request(
            "GET", self._vm_path(node, vmid) + "/status/current"
        )

    def vm_config(self, node: str | None, vmid: int) -> Any:
        return self._request("GET", self._vm_path(node, vmid) + "/config")

    def list_snapshots(self, node: str | None, vmid: int) -> Any:
        return self._request(
            "GET", self._vm_path(node, vmid) + "/snapshot"
        )

    # Alias matching the snapshot_* naming of the write methods.
    snapshot_list = list_snapshots

    def task_status(self, node: str | None, upid: str) -> Any:
        if not isinstance(upid, str) or not upid.strip():
            raise ProxmoxValidationError("task UPID must be non-empty text")
        return self._request(
            "GET",
            f"/nodes/{_quote(self._node(node))}/tasks/"
            f"{_quote(upid.strip(), safe=':')}/status",
        )

    def wait_task(
        self,
        node: str | None,
        upid: str,
        timeout: float = 300.0,
        poll_seconds: float = 2.0,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> dict:
        """Poll a task until it stops; raise on failure or timeout."""
        if timeout <= 0 or poll_seconds <= 0:
            raise ProxmoxValidationError(
                "timeout and poll_seconds must be above zero"
            )
        deadline = clock() + timeout
        while True:
            status = self.task_status(node, upid)
            if isinstance(status, dict) and status.get("status") == "stopped":
                exit_status = str(status.get("exitstatus") or "")
                if exit_status.upper() == "OK":
                    return status
                raise ProxmoxError(
                    "Proxmox task finished with an error: "
                    + sanitize_secret_text(exit_status or "unknown",
                                           (self._token,))
                )
            if clock() >= deadline:
                raise ProxmoxUnavailable(
                    f"Proxmox task did not finish within {timeout:g} "
                    "seconds; check the task in Proxmox before retrying"
                )
            sleep(min(poll_seconds, max(0.0, deadline - clock())))

    def health(self) -> dict:
        """Reachability summary; never raises."""
        try:
            version = self.version()
        except Exception as exc:
            return {
                "name": self.name,
                "status": "down",
                "detail": sanitize_secret_text(exc, (self._token,)),
                "mock": False,
                "connected": False,
                "connection_state": "disconnected",
                "base_url": self.base_url,
                "node": self.node,
            }
        release = ""
        if isinstance(version, dict):
            release = str(version.get("release") or version.get("version") or "")
        return {
            "name": self.name,
            "status": "healthy",
            "detail": (
                "Connected to Proxmox"
                + (f" {release}" if release else "")
                + f" at https://{self.host}:{self.port}."
            ),
            "mock": False,
            "connected": True,
            "connection_state": "connected",
            "version": release or None,
            "base_url": self.base_url,
            "node": self.node,
        }

    # -- state-changing methods (approval-gated by callers) ---------

    def clone_vm(
        self,
        node: str | None,
        template_vmid: int,
        newid: int,
        name: str,
        full: bool = True,
    ) -> Any:
        if not isinstance(name, str) or not _VM_NAME.match(name):
            raise ProxmoxValidationError(
                "VM name must use letters, digits, dots and dashes "
                "and start with a letter or digit"
            )
        return self._request(
            "POST",
            self._vm_path(node, template_vmid) + "/clone",
            {
                "newid": _validate_vmid(newid, "newid"),
                "name": name,
                "full": 1 if full else 0,
            },
        )

    def create_vm(
        self, node: str | None, vmid: int, config: dict
    ) -> Any:
        params = {"vmid": _validate_vmid(vmid)}
        params.update(_validate_vm_config(config))
        return self._request(
            "POST", f"/nodes/{_quote(self._node(node))}/qemu", params
        )

    def start_vm(self, node: str | None, vmid: int) -> Any:
        return self._request(
            "POST", self._vm_path(node, vmid) + "/status/start"
        )

    def stop_vm(self, node: str | None, vmid: int) -> Any:
        return self._request(
            "POST", self._vm_path(node, vmid) + "/status/stop"
        )

    def delete_vm(self, node: str | None, vmid: int) -> Any:
        """Delete a VM. Approval-gated at the operations layer."""
        return self._request("DELETE", self._vm_path(node, vmid))

    def shutdown_vm(
        self, node: str | None, vmid: int, timeout: int | None = None
    ) -> Any:
        params: dict[str, Any] = {}
        if timeout is not None:
            if (
                isinstance(timeout, bool)
                or not isinstance(timeout, int)
                or not 1 <= timeout <= 3600
            ):
                raise ProxmoxValidationError(
                    "shutdown timeout must be whole seconds from 1 to 3600"
                )
            params["timeout"] = timeout
        return self._request(
            "POST", self._vm_path(node, vmid) + "/status/shutdown", params
        )

    def reboot_vm(self, node: str | None, vmid: int) -> Any:
        return self._request(
            "POST", self._vm_path(node, vmid) + "/status/reboot"
        )

    def suspend_vm(self, node: str | None, vmid: int) -> Any:
        return self._request(
            "POST", self._vm_path(node, vmid) + "/status/suspend"
        )

    def resume_vm(self, node: str | None, vmid: int) -> Any:
        return self._request(
            "POST", self._vm_path(node, vmid) + "/status/resume"
        )

    def update_vm_config(
        self, node: str | None, vmid: int, config: dict
    ) -> Any:
        """Change resources/flags of an existing VM.

        Network keys are refused here on purpose: segment changes
        are a reviewed lab change, not an API operation, so a
        victim VM can never be moved off its segment this way.
        """
        cleaned = _validate_vm_config(config)
        refused = [key for key in cleaned
                   if key.startswith("net") or key.startswith("ipconfig")
                   or key in {"ciuser", "sshkeys", "template"}]
        if refused:
            raise ProxmoxValidationError(
                "VM config update refuses network/identity keys: "
                + ", ".join(sorted(refused))
            )
        return self._request(
            "PUT", self._vm_path(node, vmid) + "/config", cleaned
        )

    def vm_resources(self, node: str | None, vmid: int) -> dict:
        """Normalised resource/state view of one VM (read-only)."""
        status = self.vm_status(node, vmid)
        if not isinstance(status, dict):
            raise ProxmoxError("Proxmox VM status was not an object")
        return _vm_resources(status, vmid)

    def node_resources(self, node: str | None = None) -> dict:
        """Normalised resource view of the node (read-only)."""
        status = self.node_status(node)
        if not isinstance(status, dict):
            raise ProxmoxError("Proxmox node status was not an object")
        memory = status.get("memory") or {}
        rootfs = status.get("rootfs") or {}
        return {
            "node": self._node(node),
            "cpu_cores": status.get("cpuinfo", {}).get("cpus")
            if isinstance(status.get("cpuinfo"), dict) else None,
            "cpu_usage": status.get("cpu"),
            "memory_total_mb": _bytes_to_mb(memory.get("total")),
            "memory_used_mb": _bytes_to_mb(memory.get("used")),
            "disk_total_gb": _bytes_to_gb(rootfs.get("total")),
            "disk_used_gb": _bytes_to_gb(rootfs.get("used")),
            "disk_available_gb": _bytes_to_gb(rootfs.get("avail")),
            "uptime_seconds": status.get("uptime"),
            "mock": False,
            "connected": True,
            "connection_state": "connected",
        }

    def vm_health(self, node: str | None, vmid: int) -> dict:
        """Per-VM health; never raises, disconnected is explicit."""
        try:
            resources = self.vm_resources(node, vmid)
        except Exception as exc:
            return {
                "vmid": vmid,
                "status": "unavailable",
                "state": "unknown",
                "mock": False,
                "connected": False,
                "connection_state": "disconnected",
                "detail": sanitize_secret_text(exc, (self._token,)),
            }
        state = resources["state"]
        return {
            "vmid": vmid,
            "status": "healthy" if state == "running" else state,
            "state": state,
            "mock": False,
            "connected": True,
            "connection_state": "connected",
            "resources": resources,
            "detail": f"VM {vmid} is {state} on Proxmox.",
        }

    def recovery_plan(
        self, node: str | None, vmid: int, snapname: str
    ) -> dict:
        """Read-only recovery check: does the snapshot exist?

        Executes nothing. Rollback itself stays an approval-gated
        operation; this only reports whether recovery is possible
        and the steps a second person would approve.
        """
        snapname = _validate_snapshot_name(snapname)
        snapshots = self.list_snapshots(node, vmid)
        names = [
            str(item.get("name"))
            for item in snapshots or []
            if isinstance(item, dict)
        ]
        try:
            state = self.vm_resources(node, vmid)["state"]
        except Exception:
            state = "unknown"
        available = snapname in names
        return {
            "vmid": vmid,
            "snapshot": snapname,
            "snapshot_available": available,
            "snapshots": names,
            "vm_state": state,
            "mock": False,
            "connected": True,
            "connection_state": "connected",
            "requires_approval": True,
            "steps": [
                "Request rollback_snapshot for this VM and snapshot.",
                "A second person approves; the requester cannot.",
                "After rollback, verify endpoint agents report to "
                "the monitor and the isolation check passes.",
            ],
            "detail": (
                f"Snapshot {snapname!r} exists; recovery can be "
                "requested."
                if available else
                f"Snapshot {snapname!r} does not exist on VM "
                f"{vmid}; recovery to it is not possible."
            ),
        }

    def create_snapshot(
        self,
        node: str | None,
        vmid: int,
        snapname: str,
        description: str = "",
    ) -> Any:
        params: dict[str, Any] = {
            "snapname": _validate_snapshot_name(snapname)
        }
        if description:
            if len(str(description)) > 512:
                raise ProxmoxValidationError(
                    "snapshot description is too long"
                )
            params["description"] = str(description)
        return self._request(
            "POST", self._vm_path(node, vmid) + "/snapshot", params
        )

    def rollback_snapshot(
        self, node: str | None, vmid: int, snapname: str
    ) -> Any:
        return self._request(
            "POST",
            self._vm_path(node, vmid)
            + f"/snapshot/{_quote(_validate_snapshot_name(snapname))}"
            "/rollback",
        )

    def delete_snapshot(
        self, node: str | None, vmid: int, snapname: str
    ) -> Any:
        return self._request(
            "DELETE",
            self._vm_path(node, vmid)
            + f"/snapshot/{_quote(_validate_snapshot_name(snapname))}",
        )

    # Short aliases named in the task description.
    snapshot_create = create_snapshot
    snapshot_rollback = rollback_snapshot
    snapshot_delete = delete_snapshot


# ---------------------------------------------------------------------
# Approval-gated operations
# ---------------------------------------------------------------------

# action -> (required params, optional params)
_OPERATION_PARAMS: dict[str, tuple[set[str], set[str]]] = {
    "clone_vm": ({"template_vmid", "newid", "name"}, {"node", "full"}),
    "create_vm": ({"vmid", "config"}, {"node"}),
    "start_vm": ({"vmid"}, {"node"}),
    "stop_vm": ({"vmid"}, {"node"}),
    "shutdown_vm": ({"vmid"}, {"node", "timeout"}),
    "reboot_vm": ({"vmid"}, {"node"}),
    "suspend_vm": ({"vmid"}, {"node"}),
    "resume_vm": ({"vmid"}, {"node"}),
    "update_vm_config": ({"vmid", "config"}, {"node"}),
    "delete_vm": ({"vmid"}, {"node"}),
    "create_snapshot": ({"vmid", "snapname"}, {"node", "description"}),
    "rollback_snapshot": ({"vmid", "snapname"}, {"node"}),
    "delete_snapshot": ({"vmid", "snapname"}, {"node"}),
}
STATE_CHANGING_ACTIONS = tuple(_OPERATION_PARAMS)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS proxmox_operations (
    request_id TEXT PRIMARY KEY,
    action TEXT NOT NULL,
    params_json TEXT NOT NULL,
    requester TEXT NOT NULL,
    approver TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    created TEXT NOT NULL,
    decided TEXT,
    executed TEXT,
    result_json TEXT,
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_proxmox_operations_status
    ON proxmox_operations (status, created);
"""


def _now_text() -> str:
    return datetime.now(timezone.utc).isoformat()


def _locked(method):
    @wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper


def _validate_operation_params(action: str, params: Any) -> dict:
    if action not in _OPERATION_PARAMS:
        raise ProxmoxValidationError(
            f"action {action!r} is not a state-changing Proxmox "
            "operation; use one of " + ", ".join(STATE_CHANGING_ACTIONS)
        )
    if not isinstance(params, dict):
        raise ProxmoxValidationError("operation params must be an object")
    required, optional = _OPERATION_PARAMS[action]
    for key in params:
        lowered = str(key).lower()
        if lowered in {"password", "token", "secret", "api_key"} or (
            lowered.endswith(("_password", "_token", "_secret"))
        ):
            raise ProxmoxValidationError(
                f"param {key!r} would store a secret in the operation "
                "record; secrets are never accepted here"
            )
        if key not in required | optional:
            raise ProxmoxValidationError(
                f"param {key!r} is not used by {action}; allowed "
                "params are " + ", ".join(sorted(required | optional))
            )
    missing = required - set(params)
    if missing:
        raise ProxmoxValidationError(
            f"{action} needs params: " + ", ".join(sorted(missing))
        )
    cleaned = dict(params)
    if "node" in cleaned and cleaned["node"] is not None:
        cleaned["node"] = _validate_node(cleaned["node"])
    for key in ("vmid", "template_vmid", "newid"):
        if key in cleaned:
            cleaned[key] = _validate_vmid(cleaned[key], key)
    if "snapname" in cleaned:
        cleaned["snapname"] = _validate_snapshot_name(cleaned["snapname"])
    if action == "clone_vm":
        if not isinstance(cleaned["name"], str) or not _VM_NAME.match(
            cleaned["name"]
        ):
            raise ProxmoxValidationError(
                "VM name must use letters, digits, dots and dashes"
            )
        if "full" in cleaned and not isinstance(cleaned["full"], bool):
            raise ProxmoxValidationError("full must be true or false")
    if action in ("create_vm", "update_vm_config"):
        cleaned["config"] = _validate_vm_config(cleaned["config"])
    if action == "update_vm_config":
        refused = [key for key in cleaned["config"]
                   if key.startswith("net")
                   or key.startswith("ipconfig")
                   or key in {"ciuser", "sshkeys", "template"}]
        if refused:
            raise ProxmoxValidationError(
                "VM config update refuses network/identity keys: "
                + ", ".join(sorted(refused))
            )
    if "timeout" in cleaned and cleaned["timeout"] is not None:
        timeout = cleaned["timeout"]
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, int)
            or not 1 <= timeout <= 3600
        ):
            raise ProxmoxValidationError(
                "timeout must be whole seconds from 1 to 3600"
            )
    if "description" in cleaned and cleaned["description"] is not None:
        description = cleaned["description"]
        if not isinstance(description, str) or len(description) > 512:
            raise ProxmoxValidationError(
                "description must be text up to 512 characters"
            )
    try:
        json.dumps(cleaned)
    except (TypeError, ValueError):
        raise ProxmoxValidationError(
            "operation params must be JSON data"
        ) from None
    return cleaned


class ProxmoxOperations:
    """Recorded Proxmox changes, executed only after second-person
    approval. The requester can never approve their own request."""

    def __init__(
        self,
        db_path: str | Path,
        client: ProxmoxClient | None,
        platform: Any = None,
    ) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:" and self.db_path.parent != Path(""):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.client = client
        self.platform = platform
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout = 5000")
        self._db.executescript(_SCHEMA)
        self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> "ProxmoxOperations":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _audit(
        self, actor: str, action: str, target: str, result: str,
        detail: str = "",
    ) -> None:
        audit = getattr(self.platform, "audit", None)
        if not callable(audit):
            return
        try:
            audit(actor, action, target, result, detail)
        except Exception:
            pass  # the operation record is already committed

    @staticmethod
    def _record(row: sqlite3.Row) -> dict:
        return {
            "request_id": row["request_id"],
            "id": row["request_id"],
            "action": row["action"],
            "params": json.loads(row["params_json"]),
            "requester": row["requester"],
            "approver": row["approver"],
            "status": row["status"],
            "created": row["created"],
            "created_at": row["created"],
            "decided": row["decided"],
            "decided_at": row["decided"],
            "executed": row["executed"],
            "executed_at": row["executed"],
            "result": (
                json.loads(row["result_json"]) if row["result_json"] else None
            ),
            "error": row["error"],
        }

    def _require(self, request_id: str) -> dict:
        row = self._db.execute(
            "SELECT * FROM proxmox_operations WHERE request_id = ?",
            (request_id,),
        ).fetchone()
        if row is None:
            raise ValueError(
                f"proxmox operation {request_id!r} does not exist"
            )
        return self._record(row)

    @_locked
    def get(self, request_id: str) -> dict | None:
        row = self._db.execute(
            "SELECT * FROM proxmox_operations WHERE request_id = ?",
            (request_id,),
        ).fetchone()
        return self._record(row) if row else None

    get_request = get

    @_locked
    def list(self, status: str | None = None) -> list[dict]:
        if status:
            rows = self._db.execute(
                "SELECT * FROM proxmox_operations WHERE status = ? "
                "ORDER BY created, request_id",
                (status,),
            ).fetchall()
        else:
            rows = self._db.execute(
                "SELECT * FROM proxmox_operations "
                "ORDER BY created, request_id"
            ).fetchall()
        return [self._record(row) for row in rows]

    list_operations = list
    list_requests = list

    @_locked
    def request(self, action: str, params: dict, requester: str) -> dict:
        """Open a pending operation request. Executes nothing."""
        cleaned = _validate_operation_params(action, params)
        requester = str(requester or "").strip()
        if not requester:
            raise ProxmoxValidationError("requester must not be empty")
        # 12 hex characters plus a retry: a primary-key clash must
        # never lose an operation request.
        request_id = ""
        for _attempt in range(5):
            request_id = f"PX-{uuid.uuid4().hex[:12].upper()}"
            try:
                with self._db:
                    self._db.execute(
                        "INSERT INTO proxmox_operations (request_id, "
                        "action, params_json, requester, status, "
                        "created) VALUES (?, ?, ?, ?, 'pending', ?)",
                        (
                            request_id, action,
                            json.dumps(cleaned, sort_keys=True),
                            requester, _now_text(),
                        ),
                    )
                break
            except sqlite3.IntegrityError:
                continue
        else:  # pragma: no cover - five clashes in a row
            raise ProxmoxUnavailable(
                "could not allocate a unique operation request id"
            )
        self._audit(requester, "proxmox_requested", request_id,
                    "success", action)
        return self._require(request_id)

    def _decider(self, record: dict, approver: str) -> str:
        if record["status"] != "pending":
            raise ValueError(
                f"operation is already {record['status']}; decisions "
                "are final"
            )
        approver = str(approver or "").strip()
        if not approver:
            raise ProxmoxValidationError("approver must not be empty")
        if approver.strip().casefold() == str(record["requester"]).strip().casefold():
            raise ValueError(
                "the requester cannot approve or reject their own "
                "Proxmox operation; a second person must decide"
            )
        return approver

    @_locked
    def reject(
        self, request_id: str, approver: str, note: str = ""
    ) -> dict:
        record = self._require(request_id)
        approver = self._decider(record, approver)
        with self._db:
            self._db.execute(
                "UPDATE proxmox_operations SET status = 'rejected', "
                "approver = ?, decided = ?, error = ? "
                "WHERE request_id = ?",
                (approver, _now_text(), str(note or "") or None, request_id),
            )
        self._audit(approver, "proxmox_rejected", request_id, "success",
                    record["action"])
        return self._require(request_id)

    def _execute(self, action: str, params: dict) -> Any:
        if self.client is None:
            raise ProxmoxUnavailable(
                "Proxmox is not configured, so the approved operation "
                "cannot run; configure proxmox.base_url and the token "
                "environment variable"
            )
        node = params.get("node")
        if action == "clone_vm":
            return self.client.clone_vm(
                node, params["template_vmid"], params["newid"],
                params["name"], full=params.get("full", True),
            )
        if action == "create_vm":
            return self.client.create_vm(
                node, params["vmid"], params["config"]
            )
        if action == "start_vm":
            return self.client.start_vm(node, params["vmid"])
        if action == "stop_vm":
            return self.client.stop_vm(node, params["vmid"])
        if action == "delete_vm":
            return self.client.delete_vm(node, params["vmid"])
        if action == "shutdown_vm":
            return self.client.shutdown_vm(
                node, params["vmid"], timeout=params.get("timeout")
            )
        if action == "reboot_vm":
            return self.client.reboot_vm(node, params["vmid"])
        if action == "suspend_vm":
            return self.client.suspend_vm(node, params["vmid"])
        if action == "resume_vm":
            return self.client.resume_vm(node, params["vmid"])
        if action == "update_vm_config":
            return self.client.update_vm_config(
                node, params["vmid"], params["config"]
            )
        if action == "create_snapshot":
            return self.client.create_snapshot(
                node, params["vmid"], params["snapname"],
                description=params.get("description", ""),
            )
        if action == "rollback_snapshot":
            return self.client.rollback_snapshot(
                node, params["vmid"], params["snapname"]
            )
        if action == "delete_snapshot":
            return self.client.delete_snapshot(
                node, params["vmid"], params["snapname"]
            )
        raise ProxmoxValidationError(  # pragma: no cover - validated earlier
            f"unknown action {action!r}"
        )

    @_locked
    def approve(self, request_id: str, approver: str) -> dict:
        """Approve and execute. The outcome is recorded either way."""
        record = self._require(request_id)
        approver = self._decider(record, approver)
        decided = _now_text()
        with self._db:
            self._db.execute(
                "UPDATE proxmox_operations SET status = 'approved', "
                "approver = ?, decided = ? WHERE request_id = ?",
                (approver, decided, request_id),
            )
        self._audit(approver, "proxmox_approved", request_id, "success",
                    record["action"])
        try:
            result = self._execute(record["action"], record["params"])
        except Exception as exc:
            error = sanitize_secret_text(exc)
            with self._db:
                self._db.execute(
                    "UPDATE proxmox_operations SET status = 'failed', "
                    "executed = ?, error = ? WHERE request_id = ?",
                    (_now_text(), error, request_id),
                )
            self._audit(approver, "proxmox_executed", request_id,
                        "failure", f"{record['action']}: {error}")
            return self._require(request_id)
        with self._db:
            self._db.execute(
                "UPDATE proxmox_operations SET status = 'executed', "
                "executed = ?, result_json = ?, error = NULL "
                "WHERE request_id = ?",
                (
                    _now_text(),
                    json.dumps(result, sort_keys=True, default=str),
                    request_id,
                ),
            )
        self._audit(approver, "proxmox_executed", request_id, "success",
                    record["action"])
        return self._require(request_id)

    # -- read-only passthrough --------------------------------------

    def health(self) -> dict:
        if self.client is None:
            return {
                "name": "proxmox",
                "status": "unavailable",
                "detail": "Proxmox is not configured.",
                "mock": False,
                "connected": False,
                "connection_state": "disconnected",
                "configured": False,
            }
        entry = self.client.health()
        entry.setdefault(
            "connection_state",
            "connected" if entry.get("connected") else "disconnected",
        )
        entry["configured"] = True
        return entry

    def list_vms(self, node: str | None = None) -> Any:
        if self.client is None:
            raise ProxmoxUnavailable("Proxmox is not configured.")
        return self.client.list_vms(node)

    def vm_health(self, node: str | None, vmid: int) -> dict:
        """Per-VM health; disconnected is explicit, never healthy."""
        if self.client is None:
            return {
                "vmid": vmid,
                "status": "unavailable",
                "state": "unknown",
                "mock": False,
                "connected": False,
                "connection_state": "disconnected",
                "configured": False,
                "detail": "Proxmox is not configured.",
            }
        return self.client.vm_health(node, vmid)

    def vm_resources(self, node: str | None, vmid: int) -> dict:
        if self.client is None:
            raise ProxmoxUnavailable("Proxmox is not configured.")
        return self.client.vm_resources(node, vmid)

    def recovery_plan(
        self, node: str | None, vmid: int, snapname: str
    ) -> dict:
        if self.client is None:
            return {
                "vmid": vmid,
                "snapshot": snapname,
                "snapshot_available": False,
                "snapshots": [],
                "vm_state": "unknown",
                "mock": False,
                "connected": False,
                "connection_state": "disconnected",
                "configured": False,
                "requires_approval": True,
                "steps": [],
                "detail": (
                    "Proxmox is not configured, so snapshot "
                    "availability cannot be checked."
                ),
            }
        return self.client.recovery_plan(node, vmid, snapname)


# ---------------------------------------------------------------------
# Labelled mock client (development/tests; no hypervisor)
# ---------------------------------------------------------------------


class MockProxmoxClient:
    """In-memory stand-in with the real client's interface.

    Clearly labelled: ``mock`` is true and health always reports
    ``connection_state: disconnected`` because no hypervisor is
    connected. Lifecycle and snapshot rules mirror the real client
    so callers can be tested honestly: duplicate VMIDs/names and
    duplicate snapshot names on one VM are refused, and every
    snapshot gets a unique id (the same snapshot name on two VMs,
    or re-created after deletion, never collides).
    """

    name = "proxmox"
    mock = True

    def __init__(self, node: str = "mock-node") -> None:
        self.node = _validate_node(node)
        self._vms: dict[int, dict] = {}
        self._snapshot_counter = 0
        self._lock = threading.RLock()

    def __repr__(self) -> str:
        return f"MockProxmoxClient(node={self.node!r}, mock=True)"

    def health(self) -> dict:
        return {
            "name": self.name,
            "status": "not_connected",
            "detail": (
                "Mock Proxmox: no hypervisor is connected. VM "
                "records are in-memory planning data only."
            ),
            "mock": True,
            "connected": False,
            "connection_state": "disconnected",
            "configured": False,
            "node": self.node,
        }

    status = health

    def version(self) -> dict:
        return {"release": "mock", "version": "mock"}

    def nodes(self) -> list[dict]:
        return [{"node": self.node, "status": "mock", "mock": True}]

    def node_status(self, node: str | None = None) -> dict:
        self._check_node(node)
        return {"node": self.node, "mock": True, "uptime": 0}

    def node_resources(self, node: str | None = None) -> dict:
        self._check_node(node)
        return {
            "node": self.node,
            "cpu_cores": None,
            "memory_total_mb": None,
            "memory_used_mb": None,
            "disk_total_gb": None,
            "disk_used_gb": None,
            "mock": True,
            "connected": False,
            "connection_state": "disconnected",
        }

    def _check_node(self, node: str | None) -> None:
        if node is not None and _validate_node(node) != self.node:
            raise ProxmoxNotFound(
                f"mock node {node!r} does not exist", status=404)

    def _require(self, node: str | None, vmid: Any) -> dict:
        self._check_node(node)
        vmid = _validate_vmid(vmid)
        vm = self._vms.get(vmid)
        if vm is None:
            raise ProxmoxNotFound(
                f"mock VM {vmid} does not exist", status=404)
        return vm

    @staticmethod
    def _public(vm: dict) -> dict:
        return {
            "vmid": vm["vmid"],
            "name": vm["name"],
            "status": vm["state"],
            "state": vm["state"],
            "cpus": vm["config"].get("cores"),
            "maxmem": (vm["config"].get("memory") or 0) * 1024 * 1024,
            "mem": 0,
            "maxdisk": int((vm["config"].get("disk_gb") or 0)
                           * 1024 ** 3),
            "uptime": 0,
            "mock": True,
        }

    def list_vms(self, node: str | None = None) -> list[dict]:
        self._check_node(node)
        with self._lock:
            return [self._public(self._vms[vmid])
                    for vmid in sorted(self._vms)]

    def vm_status(self, node: str | None, vmid: int) -> dict:
        with self._lock:
            return self._public(self._require(node, vmid))

    def vm_config(self, node: str | None, vmid: int) -> dict:
        with self._lock:
            return dict(self._require(node, vmid)["config"])

    def vm_resources(self, node: str | None, vmid: int) -> dict:
        with self._lock:
            vm = self._require(node, vmid)
            resources = _vm_resources(self._public(vm), vm["vmid"])
            resources["mock"] = True
            resources["connected"] = False
            resources["connection_state"] = "disconnected"
            return resources

    def vm_health(self, node: str | None, vmid: int) -> dict:
        try:
            resources = self.vm_resources(node, vmid)
        except Exception as exc:
            return {
                "vmid": vmid, "status": "unavailable",
                "state": "unknown", "mock": True, "connected": False,
                "connection_state": "disconnected",
                "detail": sanitize_secret_text(exc),
            }
        return {
            "vmid": vmid,
            "status": "not_connected",
            "state": resources["state"],
            "mock": True,
            "connected": False,
            "connection_state": "disconnected",
            "resources": resources,
            "detail": "Mock VM record only; no hypervisor connected.",
        }

    def create_vm(self, node: str | None, vmid: int,
                  config: dict) -> dict:
        self._check_node(node)
        vmid = _validate_vmid(vmid)
        cleaned = _validate_vm_config(config)
        with self._lock:
            if vmid in self._vms:
                raise ProxmoxValidationError(
                    f"VMID {vmid} already exists")
            name = cleaned.get("name") or f"mock-vm-{vmid}"
            if any(vm["name"] == name for vm in self._vms.values()):
                raise ProxmoxValidationError(
                    f"a VM named {name!r} already exists")
            self._vms[vmid] = {
                "vmid": vmid, "name": name, "state": "stopped",
                "config": {**cleaned, "name": name},
                "snapshots": {},
            }
            return self._public(self._vms[vmid])

    def clone_vm(self, node: str | None, template_vmid: int,
                 newid: int, name: str, full: bool = True) -> dict:
        with self._lock:
            template = self._require(node, template_vmid)
            config = dict(template["config"])
            config["name"] = name
            return self.create_vm(node, newid, config)

    def _transition(self, node, vmid, allowed, new_state, verb):
        with self._lock:
            vm = self._require(node, vmid)
            if vm["state"] not in allowed:
                raise ProxmoxError(
                    f"VM {vm['name']!r} is {vm['state']}; it cannot "
                    f"be {verb}")
            vm["state"] = new_state
            return self._public(vm)

    def start_vm(self, node: str | None, vmid: int) -> dict:
        return self._transition(
            node, vmid, ("stopped", "suspended"), "running", "started")

    def stop_vm(self, node: str | None, vmid: int) -> dict:
        return self._transition(
            node, vmid, ("running", "paused", "suspended"),
            "stopped", "stopped")

    def shutdown_vm(self, node: str | None, vmid: int,
                    timeout: int | None = None) -> dict:
        return self._transition(
            node, vmid, ("running",), "stopped", "shut down")

    def reboot_vm(self, node: str | None, vmid: int) -> dict:
        return self._transition(
            node, vmid, ("running",), "running", "rebooted")

    def suspend_vm(self, node: str | None, vmid: int) -> dict:
        return self._transition(
            node, vmid, ("running",), "suspended", "suspended")

    def resume_vm(self, node: str | None, vmid: int) -> dict:
        return self._transition(
            node, vmid, ("suspended", "paused"), "running", "resumed")

    def delete_vm(self, node: str | None, vmid: int) -> dict:
        with self._lock:
            vm = self._require(node, vmid)
            if vm["state"] == "running":
                raise ProxmoxError(
                    f"VM {vm['name']!r} is running; stop it before "
                    "deleting")
            del self._vms[vm["vmid"]]
            return {"vmid": vm["vmid"], "name": vm["name"],
                    "deleted": True, "mock": True}

    def update_vm_config(self, node: str | None, vmid: int,
                         config: dict) -> dict:
        cleaned = _validate_vm_config(config)
        refused = [key for key in cleaned
                   if key.startswith("net")
                   or key.startswith("ipconfig")
                   or key in {"ciuser", "sshkeys", "template"}]
        if refused:
            raise ProxmoxValidationError(
                "VM config update refuses network/identity keys: "
                + ", ".join(sorted(refused)))
        with self._lock:
            vm = self._require(node, vmid)
            vm["config"].update(cleaned)
            if "name" in cleaned:
                vm["name"] = cleaned["name"]
            return dict(vm["config"])

    # -- snapshots ---------------------------------------------------

    def list_snapshots(self, node: str | None, vmid: int) -> list[dict]:
        with self._lock:
            vm = self._require(node, vmid)
            return [dict(item) for item in vm["snapshots"].values()]

    snapshot_list = list_snapshots

    def create_snapshot(self, node: str | None, vmid: int,
                        snapname: str,
                        description: str = "") -> dict:
        snapname = _validate_snapshot_name(snapname)
        with self._lock:
            vm = self._require(node, vmid)
            if snapname in vm["snapshots"]:
                raise ProxmoxValidationError(
                    f"VM {vm['name']!r} already has a snapshot "
                    f"named {snapname!r}")
            self._snapshot_counter += 1
            record = {
                # Unique across VMs and across delete/re-create:
                # never derived from the name alone.
                "snapshot_id": (
                    f"SNAP-MOCK-{self._snapshot_counter:06d}"),
                "id": f"SNAP-MOCK-{self._snapshot_counter:06d}",
                "name": snapname,
                "vmid": vm["vmid"],
                "description": str(description or ""),
                "state_at_snapshot": vm["state"],
                "mock": True,
            }
            vm["snapshots"][snapname] = record
            return dict(record)

    def rollback_snapshot(self, node: str | None, vmid: int,
                          snapname: str) -> dict:
        snapname = _validate_snapshot_name(snapname)
        with self._lock:
            vm = self._require(node, vmid)
            record = vm["snapshots"].get(snapname)
            if record is None:
                raise ProxmoxNotFound(
                    f"snapshot {snapname!r} does not exist on VM "
                    f"{vmid}", status=404)
            vm["state"] = "stopped"
            result = self._public(vm)
            result.update(restored=True, snapshot=snapname,
                          snapshot_id=record["snapshot_id"])
            return result

    def delete_snapshot(self, node: str | None, vmid: int,
                        snapname: str) -> dict:
        snapname = _validate_snapshot_name(snapname)
        with self._lock:
            vm = self._require(node, vmid)
            record = vm["snapshots"].pop(snapname, None)
            if record is None:
                raise ProxmoxNotFound(
                    f"snapshot {snapname!r} does not exist on VM "
                    f"{vmid}", status=404)
            return {"vmid": vmid, "snapshot": snapname,
                    "snapshot_id": record["snapshot_id"],
                    "deleted": True, "mock": True}

    snapshot_create = create_snapshot
    snapshot_rollback = rollback_snapshot
    snapshot_delete = delete_snapshot

    def recovery_plan(self, node: str | None, vmid: int,
                      snapname: str) -> dict:
        snapname = _validate_snapshot_name(snapname)
        try:
            snapshots = self.list_snapshots(node, vmid)
            state = self.vm_resources(node, vmid)["state"]
        except Exception as exc:
            return {
                "vmid": vmid, "snapshot": snapname,
                "snapshot_available": False, "snapshots": [],
                "vm_state": "unknown", "mock": True,
                "connected": False,
                "connection_state": "disconnected",
                "requires_approval": True, "steps": [],
                "detail": sanitize_secret_text(exc),
            }
        names = [item["name"] for item in snapshots]
        return {
            "vmid": vmid, "snapshot": snapname,
            "snapshot_available": snapname in names,
            "snapshots": names, "vm_state": state, "mock": True,
            "connected": False, "connection_state": "disconnected",
            "requires_approval": True,
            "steps": [
                "Request rollback_snapshot for this VM and snapshot.",
                "A second person approves; the requester cannot.",
                "After rollback, verify endpoint agents and "
                "isolation in the real lab.",
            ],
            "detail": (
                "Mock snapshot record only; no hypervisor connected."
            ),
        }

    def task_status(self, node: str | None, upid: str) -> dict:
        self._check_node(node)
        return {"status": "stopped", "exitstatus": "OK", "mock": True}

    def wait_task(self, node: str | None, upid: str, **kwargs) -> dict:
        return self.task_status(node, upid)
