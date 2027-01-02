"""Real Wazuh manager API client (read-only).

Authentication is either a bearer token supplied directly, or a
username/password pair exchanged at ``POST
/security/user/authenticate`` for a token that is cached and
refreshed once on an HTTP 401. Credentials come from environment
variables named in the config (see :mod:`soc.mode`); they are never
stored, logged, or included in errors or ``repr``.

The same transport injection and SSRF/TLS guards as the Proxmox
client apply: HTTPS only, loopback/private or ``.local``/``.lan``/
``.internal`` hosts (or an explicit allowlist), TLS verification on
unless ``allow_insecure=True`` is passed explicitly for development.

This client only reads: agents and manager status. Alert ingestion
is file-based (see :mod:`soc.ingestion_service`), matching how the
manager exports ``alerts.json``.
"""

from __future__ import annotations

import base64
import json
import ssl
from pathlib import Path
from typing import Any

from .proxmox import (
    Transport,
    make_https_transport,
    parse_lab_https_url,
    sanitize_secret_text,
)


class WazuhError(Exception):
    """A Wazuh request failed. Messages never contain credentials."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class WazuhAuthError(WazuhError):
    """HTTP 401/403: credentials or token were refused."""


class WazuhNotFound(WazuhError):
    """HTTP 404: the requested resource does not exist."""


class WazuhUnavailable(WazuhError):
    """The Wazuh manager could not be reached."""


class WazuhValidationError(ValueError):
    """A request was refused locally before anything was sent."""


class WazuhClient:
    """HTTPS client for one Wazuh manager API (usually port 55000)."""

    name = "wazuh"
    mock = False

    def __init__(
        self,
        base_url: str,
        username: str | None = None,
        password: str | None = None,
        token: str | None = None,
        ca_bundle: str | None = None,
        verify_tls: bool = True,
        timeout: float = 10.0,
        transport: Transport | None = None,
        allow_insecure: bool = False,
        allowlist: tuple[str, ...] = (),
    ) -> None:
        host, port, path = parse_lab_https_url(
            base_url, service="wazuh", allowlist=tuple(allowlist)
        )
        if token is not None and (not isinstance(token, str)
                                  or not token.strip()):
            raise WazuhValidationError("wazuh token must be non-empty text")
        if isinstance(token, str) and any(
            char.isspace() or ord(char) < 32 for char in token.strip()
        ):
            raise WazuhValidationError(
                "wazuh token must not contain spaces or control "
                "characters (it is sent in an Authorization header)"
            )
        if username is not None and (
            not isinstance(username, str) or not username.strip()
        ):
            raise WazuhValidationError("wazuh username must be non-empty text")
        if isinstance(username, str) and (
            ":" in username
            or any(ord(char) < 32 for char in username)
        ):
            # A colon would corrupt the Basic-auth "user:password"
            # pair and could authenticate as a different account.
            raise WazuhValidationError(
                "wazuh username must not contain ':' or control "
                "characters"
            )
        if password is not None and not isinstance(password, str):
            raise WazuhValidationError("wazuh password must be text")
        if not token and not (username and password):
            raise WazuhValidationError(
                "wazuh credentials are missing; set a token, or a "
                "username plus the password environment variable named "
                "in the config"
            )
        if not verify_tls and not allow_insecure:
            raise WazuhValidationError(
                "verify_tls=False is refused unless allow_insecure=True "
                "is passed explicitly (development only, never in the "
                "laboratory)"
            )
        if ca_bundle and not Path(ca_bundle).is_file():
            raise WazuhValidationError(
                f"wazuh ca_bundle file not found: {ca_bundle}"
            )
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or timeout <= 0
        ):
            raise WazuhValidationError(
                "timeout must be a number of seconds above zero"
            )
        self.host = host
        self.port = port
        self.base_url = f"https://{host}:{port}{path}"
        self.username = username.strip() if username else None
        self.verify_tls = bool(verify_tls)
        self.timeout = float(timeout)
        self._password = password
        self._token = token.strip() if token else None
        self._token_from_password = False
        self._transport = transport or make_https_transport(
            timeout=self.timeout,
            ca_bundle=ca_bundle,
            verify_tls=self.verify_tls,
        )

    def __repr__(self) -> str:
        return (
            f"WazuhClient(base_url={self.base_url!r}, "
            f"username={self.username!r}, verify_tls={self.verify_tls})"
        )

    def _secrets(self) -> tuple[str, ...]:
        return tuple(
            secret for secret in (self._password, self._token) if secret
        )

    def _send(
        self, method: str, path: str, headers: dict, body: bytes = b""
    ) -> tuple[int, str]:
        url = self.base_url + path
        sent = {"Accept": "application/json", **headers}
        try:
            status, _headers, raw = self._transport(method, url, sent, body)
        except (TimeoutError, ConnectionError, OSError, ssl.SSLError) as exc:
            raise WazuhUnavailable(
                "could not reach the Wazuh manager at "
                f"https://{self.host}:{self.port}: "
                + sanitize_secret_text(exc, self._secrets())
            ) from None
        return status, raw.decode("utf-8", errors="replace") if raw else ""

    def _parse(self, method: str, path: str, status: int, text: str) -> Any:
        if status in (401, 403):
            raise WazuhAuthError(
                "the Wazuh manager refused the credentials (HTTP "
                f"{status}); check the username, password or token",
                status=status,
            )
        if status == 404:
            raise WazuhNotFound(
                f"the Wazuh manager reported not found (HTTP 404) for "
                f"{method} {path}",
                status=status,
            )
        if status >= 400:
            detail = ""
            try:
                parsed = json.loads(text) if text else {}
                if isinstance(parsed, dict):
                    detail = str(
                        parsed.get("detail") or parsed.get("title")
                        or parsed.get("message") or ""
                    )
            except json.JSONDecodeError:
                detail = text
            message = (
                f"the Wazuh manager returned HTTP {status} for "
                f"{method} {path}"
            )
            detail = sanitize_secret_text(detail, self._secrets())
            if detail:
                message += f": {detail}"
            raise WazuhError(message, status=status)
        if not text.strip():
            return None
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            raise WazuhError(
                f"Wazuh reply to {method} {path} was not valid JSON",
                status=status,
            ) from None
        if isinstance(parsed, dict) and "data" in parsed:
            return parsed["data"]
        return parsed

    def authenticate(self) -> str:
        """Exchange username/password for a bearer token (cached)."""
        if not (self.username and self._password):
            raise WazuhValidationError(
                "username and password are needed to authenticate"
            )
        basic = base64.b64encode(
            f"{self.username}:{self._password}".encode("utf-8")
        ).decode("ascii")
        path = "/security/user/authenticate"
        status, text = self._send(
            "POST", path, {"Authorization": f"Basic {basic}"}
        )
        data = self._parse("POST", path, status, text)
        token = data.get("token") if isinstance(data, dict) else None
        if not isinstance(token, str) or not token:
            raise WazuhError(
                "the Wazuh manager did not return an authentication token"
            )
        self._token = token
        self._token_from_password = True
        return token

    def _request(self, method: str, path: str) -> Any:
        if not self._token:
            self.authenticate()
        status, text = self._send(
            method, path, {"Authorization": f"Bearer {self._token}"}
        )
        if status == 401 and self._token_from_password and self._password:
            # Cached token expired: authenticate once more and retry.
            self._token = None
            self.authenticate()
            status, text = self._send(
                method, path, {"Authorization": f"Bearer {self._token}"}
            )
        return self._parse(method, path, status, text)

    # -- read methods ----------------------------------------------

    def _agents_payload(self, limit: int) -> tuple[list[dict], dict]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not (
            1 <= limit <= 100000
        ):
            raise WazuhValidationError(
                "limit must be a whole number from 1 to 100000"
            )
        data = self._request(
            "GET", f"/agents?limit={limit}&select=id,name,status,ip,os.name"
        )
        meta = {"total_reported": None, "failed_items": 0,
                "truncated": False, "limit": limit}
        if isinstance(data, dict):
            items = data.get("affected_items")
            if isinstance(items, list):
                total = data.get("total_affected_items")
                if isinstance(total, int) and not isinstance(total, bool):
                    meta["total_reported"] = total
                    meta["truncated"] = total > len(items)
                failed = data.get("failed_items")
                if isinstance(failed, list):
                    meta["failed_items"] = len(failed)
                elif isinstance(failed, int) and not isinstance(failed, bool):
                    meta["failed_items"] = failed
                agents = [item for item in items if isinstance(item, dict)]
                if len(agents) != len(items):
                    raise WazuhError(
                        "the Wazuh manager returned agent entries that "
                        "were not objects; agent state is unknown, "
                        "not empty"
                    )
                return agents, meta
        if isinstance(data, list):
            agents = [item for item in data if isinstance(item, dict)]
            if len(agents) != len(data):
                raise WazuhError(
                    "the Wazuh manager returned agent entries that "
                    "were not objects; agent state is unknown, not empty"
                )
            meta["total_reported"] = len(agents)
            return agents, meta
        # A malformed reply is not "zero agents": that reading made a
        # broken manager look like a clean, empty one.
        raise WazuhError(
            "the Wazuh manager reply did not contain an agent list; "
            "agent state is unknown, not empty"
        )

    def agents(self, limit: int = 500) -> list[dict]:
        """Agent records from the manager (id, name, status, ip...).

        Raises WazuhError on a malformed reply instead of returning
        an empty list. Use agent_health() when truncation beyond
        ``limit`` matters.
        """
        agents, _meta = self._agents_payload(limit)
        return agents

    def agent_health(self) -> dict:
        """Counts by agent status, plus a trimmed agent list."""
        agents, meta = self._agents_payload(500)
        counts: dict[str, int] = {}
        trimmed = []
        for agent in agents:
            status = str(agent.get("status") or "unknown").lower()
            counts[status] = counts.get(status, 0) + 1
            os_info = agent.get("os") if isinstance(agent.get("os"), dict) else {}
            trimmed.append({
                "id": agent.get("id"),
                "name": agent.get("name"),
                "status": status,
                "status_label": {
                    "active": "Active",
                    "disconnected": "Disconnected",
                    "pending": "Pending",
                    "never_connected": "Never connected",
                }.get(status, status.replace("_", " ").capitalize()),
                "connected": status == "active",
                "ip": agent.get("ip"),
                "os": os_info.get("name") if os_info else None,
            })
        return {
            "name": self.name,
            "mock": False,
            "connected": True,
            "total": len(agents),
            "active": counts.get("active", 0),
            "disconnected": counts.get("disconnected", 0),
            "pending": counts.get("pending", 0),
            "never_connected": counts.get("never_connected", 0),
            "counts": counts,
            "agents": trimmed,
            "total_reported": meta["total_reported"],
            "truncated": meta["truncated"],
            "failed_items": meta["failed_items"],
            "detail": (
                f"manager reported {meta['total_reported']} agent(s) "
                f"but only {len(agents)} were returned (limit "
                f"{meta['limit']}); counts cover the returned agents only"
                if meta["truncated"] else
                f"{len(agents)} agent(s) returned by the manager"
            ) + (
                f"; {meta['failed_items']} agent item(s) failed"
                if meta["failed_items"] else ""
            ),
        }

    def manager_status(self) -> Any:
        """Daemon status from ``GET /manager/status``."""
        return self._request("GET", "/manager/status")

    def manager_info(self) -> Any:
        return self._request("GET", "/manager/info")

    def health(self) -> dict:
        """Reachability summary; never raises.

        ``healthy`` requires evidence: every reported daemon
        running AND at least one active agent with none
        disconnected/never-connected. Reachable-but-unproven is
        ``degraded`` (or ``unknown`` when the manager returned no
        usable daemon/agent evidence at all), never healthy.
        """
        try:
            status = self.manager_status()
        except Exception as exc:
            return {
                "name": self.name,
                "status": "down",
                "detail": sanitize_secret_text(exc, self._secrets()),
                "mock": False,
                "connected": False,
                "status_label": "Down",
                "source": "wazuh",
                "source_label": "Wazuh",
                "base_url": self.base_url,
            }
        daemons = status if isinstance(status, dict) else {}
        running = sum(
            1 for value in daemons.values()
            if str(value).lower() == "running"
        )
        agents = None
        agent_error = ""
        try:
            agents = self.agent_health()
        except Exception as exc:
            agent_error = sanitize_secret_text(exc, self._secrets())
        reasons = []
        if not daemons:
            reasons.append("manager returned no daemon status evidence")
        elif running < len(daemons):
            reasons.append(
                f"only {running} of {len(daemons)} daemons running")
        if agents is None:
            reasons.append(
                "agent evidence unavailable"
                + (f": {agent_error}" if agent_error else ""))
        elif not agents["total"]:
            reasons.append("no agents are registered with the manager")
        else:
            if not agents["active"]:
                reasons.append("no agent is active")
            bad = agents["disconnected"] + agents["never_connected"]
            if bad:
                reasons.append(
                    f"{bad} agent(s) disconnected or never connected")
            if agents["pending"]:
                reasons.append(f"{agents['pending']} agent(s) pending")
            if agents.get("truncated"):
                reasons.append(
                    "agent list was truncated at the query limit, so "
                    "unreturned agents were not checked")
            if agents.get("failed_items"):
                reasons.append(
                    f"{agents['failed_items']} agent item(s) failed "
                    "in the manager reply")
        if not reasons:
            health_status = "healthy"
        elif not daemons and agents is None:
            health_status = "unknown"
        else:
            health_status = "degraded"
        detail = (
            "Connected to the Wazuh manager at "
            f"https://{self.host}:{self.port}. "
            + (f"{running} of {len(daemons)} daemons running. "
               if daemons else "")
            + (f"{agents['active']} of {agents['total']} agents active. "
               if agents else "")
            + ("; ".join(reasons) if reasons else "All checks passed.")
        )
        return {
            "name": self.name,
            "status": health_status,
            "detail": detail,
            "mock": False,
            "connected": True,
            "status_label": health_status.capitalize(),
            "source": "wazuh",
            "source_label": "Wazuh",
            "base_url": self.base_url,
            "manager_status": daemons or None,
            "agents": agents,
            "healthy_reasons": reasons,
        }
