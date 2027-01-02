"""TLS configuration for the management console.

The console binds to loopback by default, where plain HTTP inside
the same machine is acceptable for development. As soon as the
console is reachable from another machine (laboratory management
network), TLS is required so passwords and session cookies are not
sent in clear text. Certificates come from the lab's own CA; see
``deployment/generate-lab-ca.sh``. Nothing here downloads anything.
"""

from __future__ import annotations

import os
import stat
import ssl
from pathlib import Path
from typing import Any

from .mode import is_loopback_host


def tls_settings(config: dict | None = None) -> dict:
    """Resolve TLS settings from config dict and environment.

    Environment variables win: SOC_TLS_CERT, SOC_TLS_KEY,
    SOC_TLS_CA. Paths only — never certificate contents or keys in
    configuration files committed to the repository.
    """
    section: dict[str, Any] = {}
    if isinstance(config, dict):
        raw = config.get("tls") or config.get("security")
        if isinstance(raw, dict):
            section = raw
    elif config is not None:
        security = getattr(config, "security", None)
        if security is not None:
            section = {
                "cert_path": getattr(security, "tls_cert_path", None),
                "key_path": getattr(security, "tls_key_path", None),
                "ca_path": getattr(security, "tls_ca_path", None),
                "require_tls": getattr(security, "require_tls", False),
            }
    return {
        "cert_path": os.environ.get("SOC_TLS_CERT")
        or str(section.get("cert_path") or section.get("tls_cert_path") or ""),
        "key_path": os.environ.get("SOC_TLS_KEY")
        or str(section.get("key_path") or section.get("tls_key_path") or ""),
        "ca_path": os.environ.get("SOC_TLS_CA")
        or str(section.get("ca_path") or section.get("tls_ca_path") or ""),
        "require_tls": bool(section.get("require_tls", False)),
    }


def tls_errors(
    settings: dict, *, host: str, laboratory: bool
) -> list[str]:
    """Plain-English problems with a TLS setup for this bind host."""
    errors: list[str] = []
    cert = settings.get("cert_path") or ""
    key = settings.get("key_path") or ""
    if bool(cert) != bool(key):
        errors.append(
            "tls.cert_path and tls.key_path must be set together"
        )
    for label, path in (("tls.cert_path", cert), ("tls.key_path", key),
                        ("tls.ca_path", settings.get("ca_path") or "")):
        if path and not Path(path).is_file():
            errors.append(f"{label}: file not found: {path}")
    remote = not is_loopback_host(host)
    if laboratory and remote and not (cert and key):
        errors.append(
            "laboratory mode on a non-loopback address requires TLS "
            "(set SOC_TLS_CERT and SOC_TLS_KEY from the lab CA); "
            "plain HTTP would expose passwords and session cookies"
        )
    if settings.get("require_tls") and not (cert and key):
        errors.append(
            "tls.require_tls is true but no certificate/key is configured"
        )
    if key and os.name == "posix" and Path(key).is_file():
        if stat.S_IMODE(Path(key).stat().st_mode) & 0o077:
            errors.append(
                "tls.key_path is readable by group/other; restrict "
                "the private key to its owner (chmod 600)"
            )
    if cert and key and Path(cert).is_file() and Path(key).is_file():
        # Files existing is not enough: a mismatched cert/key pair
        # or a corrupt file must fail preflight, not first start.
        try:
            build_ssl_context(settings)
        except (OSError, ssl.SSLError) as exc:
            errors.append(
                f"tls certificate/key could not be loaded: {exc}"
            )
    return errors


def build_ssl_context(settings: dict) -> ssl.SSLContext | None:
    """Server SSL context, or None when TLS is not configured."""
    cert = settings.get("cert_path") or ""
    key = settings.get("key_path") or ""
    if not (cert and key):
        return None
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.options |= ssl.OP_NO_COMPRESSION
    context.load_cert_chain(certfile=cert, keyfile=key)
    ca = settings.get("ca_path") or ""
    if ca:
        context.load_verify_locations(cafile=ca)
        # Without verify_mode the CA above would be loaded but
        # never used. OPTIONAL requests a client certificate when
        # the browser has one, without locking out browsers that
        # do not; it is not client-certificate authentication.
        context.verify_mode = ssl.CERT_OPTIONAL
    return context


def tls_status(settings: dict, *, host: str, laboratory: bool) -> dict:
    """Status for the health/settings pages; no secret material."""
    errors = tls_errors(settings, host=host, laboratory=laboratory)
    enabled = bool(settings.get("cert_path") and settings.get("key_path"))
    return {
        "tls_enabled": enabled,
        "tls_required": bool(
            settings.get("require_tls")
            or (laboratory and not is_loopback_host(host))
        ),
        "loopback_only": is_loopback_host(host),
        "errors": errors,
        "detail": (
            "TLS enabled with lab CA certificate."
            if enabled and not errors
            else "Loopback-only plain HTTP; TLS required before "
            "remote management access."
            if not errors
            else "; ".join(errors)
        ),
    }
