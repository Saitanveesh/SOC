"""Offline preflight checks ("doctor") for a SOC installation.

Run this before starting the console, especially on the lab machine
after carrying the repository in on removable media. Everything is
local and read-only: no network connection is opened except a
bind-and-close test of the console port on this machine, nothing is
downloaded, and no file is changed.

Each check returns a plain-English result with a status of
``pass``, ``warn`` or ``fail``:

- ``fail`` -- do not start in laboratory mode until this is fixed.
- ``warn`` -- the console can start, but a person should look.
- ``pass`` -- checked and fine.

The coordinator wires this into the CLI, for example::

    from soc.doctor import format_report, run_doctor
    result = run_doctor(config_path=..., db_path=...)
    print(format_report(result))
    return 1 if result["summary"]["fail"] else 0

``main()`` below is also usable directly:
``python3 -m soc.doctor --config config/lab.json --db soc.db``.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import shutil
import socket
import sqlite3
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

PASS = "pass"
WARN = "warn"
FAIL = "fail"

_REPO_ROOT = Path(__file__).resolve().parents[2]
_MIN_PYTHON = (3, 11)
_ISOLATION_CHECKS = (
    "exercise_network_isolated",
    "no_internet_route",
    "no_campus_route",
    "management_restricted",
    "firewall_rules_checked",
)
# Words that mean "a person still has to fill this in".
_PLACEHOLDER = re.compile(
    r"CONFIGURE|CHANGE[_ -]?ME|\{\{[^}]+\}\}|<[^>\n]{1,60}>|TODO|FIXME",
    re.IGNORECASE,
)
_SECRET_KEY = re.compile(
    r"(password|token|secret|api_?key|credential|private_?key)",
    re.IGNORECASE,
)


def _check(name: str, status: str, detail: str) -> dict:
    return {"name": name, "status": status, "detail": detail}


def _is_loopback(host: str) -> bool:
    text = (host or "").strip().lower()
    if text == "localhost":
        return True
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        import ipaddress

        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


# ----------------------------------------------------------------------
# Individual checks (each returns one check dict, never raises)
# ----------------------------------------------------------------------


def check_python() -> dict:
    version = ".".join(str(part) for part in sys.version_info[:3])
    if sys.version_info >= _MIN_PYTHON:
        return _check("python", PASS, f"Python {version} (3.11 or newer).")
    return _check(
        "python", FAIL,
        f"Python {version} is too old; install Python 3.11 or newer "
        "from the offline media.",
    )


def check_stdlib_only(root: Path) -> dict:
    """AST-scan src/ and deployment/ imports; stdlib + soc only.

    Deployment scripts run on the lab machine too, so a third-party
    import there breaks the offline install just as surely as one
    in the backend.
    """
    source_dir = root / "src" / "soc"
    if not source_dir.is_dir():
        return _check(
            "stdlib-only", FAIL,
            f"Backend package not found at {source_dir}.",
        )
    stdlib = set(sys.stdlib_module_names) | {"__future__", "soc"}
    offenders: dict[str, list[str]] = {}
    unreadable: list[str] = []
    scan_files = sorted((root / "src").rglob("*.py"))
    deployment_dir = root / "deployment"
    if deployment_dir.is_dir():
        scan_files += sorted(deployment_dir.rglob("*.py"))
    for path in scan_files:
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, SyntaxError) as exc:
            unreadable.append(f"{path.name}: {exc}")
            continue
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level:  # relative import inside soc
                    continue
                names = [node.module or ""]
            for name in names:
                top = name.split(".")[0]
                if top and top not in stdlib:
                    offenders.setdefault(top, []).append(path.name)
    if unreadable:
        return _check(
            "stdlib-only", FAIL,
            "Some backend files could not be read/parsed: "
            + "; ".join(unreadable[:5]),
        )
    if offenders:
        detail = "; ".join(
            f"{module} (in {', '.join(sorted(set(files))[:3])})"
            for module, files in sorted(offenders.items())
        )
        return _check(
            "stdlib-only", FAIL,
            "Backend/deployment code imports non-standard-library "
            f"modules, so the offline install would break: {detail}.",
        )
    return _check(
        "stdlib-only", PASS,
        "Backend and deployment scripts import only the Python "
        "standard library; nothing to download.",
    )


def check_dependency_manifest(root: Path) -> dict:
    """pyproject dependencies=[] must match the stdlib-only claim."""
    pyproject = root / "pyproject.toml"
    if not pyproject.is_file():
        return _check(
            "dependency-manifest", WARN,
            "pyproject.toml not found; cannot confirm the "
            "dependency list.",
        )
    try:
        import tomllib

        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        dependencies = data.get("project", {}).get("dependencies")
        requires_python = data.get("project", {}).get("requires-python")
        build_requires = data.get("build-system", {}).get("requires")
    except Exception as exc:  # malformed TOML must not crash doctor
        return _check(
            "dependency-manifest", FAIL,
            f"pyproject.toml could not be parsed: {exc}",
        )
    if dependencies:
        return _check(
            "dependency-manifest", FAIL,
            "pyproject.toml lists runtime dependencies "
            f"({', '.join(str(d) for d in dependencies)}), but the "
            "offline package promises none. Either vendor them in "
            "the offline package or remove the dependency.",
        )
    detail = "pyproject.toml declares no runtime dependencies."
    if requires_python:
        detail += f" requires-python: {requires_python}."
    # The supported offline install is PYTHONPATH=src (see the
    # deployment scripts); pip install would need the build-system
    # backend (setuptools) from an index, which the lab does not
    # have. That is a build-time note, not a runtime dependency.
    detail += (
        " Install offline with PYTHONPATH=src; do not pip install "
        "in the lab"
        + (f" (build-system requires {', '.join(map(str, build_requires))}"
           ", fetched only when building a distribution online)."
           if build_requires else ".")
    )
    manifest = root / "deployment" / "package-manifest.txt"
    if manifest.is_file():
        pins = [
            line.strip()
            for line in manifest.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        unexpected = [pin for pin in pins if not pin.startswith("python")]
        if unexpected:
            return _check(
                "dependency-manifest", WARN,
                "deployment/package-manifest.txt lists extra "
                f"packages ({', '.join(unexpected)}) that pyproject "
                "does not; make the two agree.",
            )
    return _check("dependency-manifest", PASS, detail)


_PRIVATE_NAME_PARTS = (
    "token", "secret", "credential", "password", "filled-slots",
    "private-key", "private_key",
)
_PRIVATE_NAMES = {
    "checksums.sha256", "offline-package-manifest.json",
    "package-slots.json", "soc.env", ".env",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
}


def _is_private_rel(relative: Path) -> bool:
    """Filled/private files: never packaged, not "extra" tampering."""
    name = relative.name.lower()
    if ".example." in name or name.endswith(".example"):
        return False
    if name in _PRIVATE_NAMES or name.startswith(
            (".env.", "id_rsa", "id_ed25519", "id_ecdsa")):
        return True
    if ".local." in name or name.endswith(".local"):
        return True
    if any(part in name for part in _PRIVATE_NAME_PARTS):
        return True
    if relative.parts and relative.parts[0] == "config" \
            and name.endswith(".json"):
        return True
    return False


def _sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _extra_files(root: Path, allowed: set[str],
                 exclude: Path | None = None) -> list[str]:
    """Files under root the manifest does not list (tamper hiding)."""
    extra = []
    exclude_resolved = exclude.resolve() if exclude else None
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if any(part in {".git", "__pycache__", ".venv", "node_modules"}
               for part in relative.parts):
            continue
        if path.is_symlink():
            extra.append(f"{relative.as_posix()}: unlisted symlink")
            continue
        if not path.is_file() or path.suffix.lower() in (".pyc", ".pyo"):
            continue
        if exclude_resolved is not None \
                and path.resolve() == exclude_resolved:
            continue
        if _is_private_rel(relative):
            continue
        if relative.as_posix() not in allowed:
            extra.append(f"{relative.as_posix()}: not in manifest")
    return extra


def _check_offline_manifest(root: Path, laboratory: bool) -> dict:
    """Package tree: manifest.json is authoritative.

    A deployment/checksums.sha256 generated over the source
    checkout names files the package does not carry, so it is
    ignored here rather than failing every extracted tree.
    """
    manifest = root / "manifest.json"
    try:
        data = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return _check(
            "file-checksums", FAIL,
            f"Offline package manifest.json could not be read: {exc}")
    if not isinstance(data, dict) or data.get("format_version") != 1:
        return _check(
            "file-checksums", FAIL,
            "Offline package manifest.json has an unsupported "
            "format_version; rebuild the package.")
    failures: list[str] = []
    allowed = {"manifest.json"}
    checked = 0
    root_resolved = root.resolve()
    for entry in data.get("repo_files") or []:
        if not isinstance(entry, dict):
            failures.append("manifest repo_files entry is not an object")
            continue
        relative = str(entry.get("path", ""))
        allowed.add(relative)
        target = (root / relative).resolve()
        if Path(relative).is_absolute() or ".." in Path(relative).parts \
                or root_resolved not in target.parents:
            failures.append(f"{relative}: path escapes the package")
            continue
        if not target.is_file():
            failures.append(f"{relative}: missing")
            continue
        checked += 1
        if entry.get("size_bytes") != target.stat().st_size:
            failures.append(f"{relative}: size mismatch")
        if _sha256_of(target) != str(entry.get("sha256", "")).lower():
            failures.append(f"{relative}: checksum mismatch")
    missing_slots = []
    for slot in data.get("slots") or []:
        if not isinstance(slot, dict):
            failures.append("manifest slot entry is not an object")
            continue
        package_path = slot.get("package_path")
        if slot.get("status") == "present" and isinstance(
                package_path, str):
            allowed.add(package_path)
            target = (root / package_path).resolve()
            if root_resolved not in target.parents \
                    or not target.is_file():
                failures.append(
                    f"slot {slot.get('slot_id')}: file missing "
                    f"({package_path})")
            elif _sha256_of(target) != str(
                    slot.get("sha256", "")).lower():
                failures.append(
                    f"slot {slot.get('slot_id')}: checksum mismatch")
            else:
                checked += 1
        elif slot.get("required", True):
            missing_slots.append(str(slot.get("slot_id", "?")))
    failures.extend(_extra_files(root, allowed, exclude=manifest))
    if failures:
        return _check(
            "file-checksums", FAIL,
            f"{len(failures)} problem(s) against manifest.json: "
            + "; ".join(failures[:8])
            + ". Do not use this copy in the laboratory.")
    if missing_slots:
        return _check(
            "file-checksums", FAIL if laboratory else WARN,
            f"All {checked} packaged files match manifest.json, "
            "but required offline slot(s) are still missing: "
            + ", ".join(missing_slots) + ".")
    return _check(
        "file-checksums", PASS,
        f"All {checked} packaged files match manifest.json.")


def check_manifest_hashes(
    root: Path, manifest_path: Path | None,
    laboratory: bool = False,
) -> dict:
    """Verify package manifest.json, else deployment/checksums.sha256.

    Unlisted extra files fail in both modes: that is exactly how a
    tampered copy hides. Filled/private files (never packaged) are
    not counted as extra.
    """
    if manifest_path is None and (root / "manifest.json").is_file():
        return _check_offline_manifest(root, laboratory)
    manifest = manifest_path or (root / "deployment" / "checksums.sha256")
    if not manifest.is_file():
        return _check(
            "file-checksums", WARN,
            "No checksum manifest (manifest.json in a package tree, "
            "or deployment/checksums.sha256 in a source checkout). "
            "Build/verify the offline package, or generate "
            "checksums on the source machine with "
            "deployment/verify-packages.py, before laboratory use.",
        )
    failures: list[str] = []
    listed: set[str] = set()
    checked = 0
    root_resolved = root.resolve()
    for number, line in enumerate(
        manifest.read_text(encoding="utf-8", errors="replace").splitlines(),
        start=1,
    ):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or not re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
            failures.append(f"line {number} is not '<sha256>  <path>'")
            continue
        expected, relative = parts[0].lower(), parts[1].strip().lstrip("*")
        if relative in listed:
            failures.append(f"{relative}: duplicate manifest entry")
            continue
        listed.add(relative)
        target = (root / relative).resolve()
        if root_resolved not in target.parents and target != root_resolved:
            failures.append(f"{relative}: path escapes the repository")
            continue
        if not target.is_file():
            failures.append(f"{relative}: missing")
            continue
        checked += 1
        if _sha256_of(target) != expected:
            failures.append(f"{relative}: checksum mismatch")
    failures.extend(_extra_files(root, listed, exclude=manifest))
    if failures:
        return _check(
            "file-checksums", FAIL,
            f"{len(failures)} problem(s) against {manifest.name}: "
            + "; ".join(failures[:8])
            + ". Do not use this copy in the laboratory.",
        )
    return _check(
        "file-checksums", PASS,
        f"All {checked} files match {manifest.name}.",
    )


def _placeholder_slots(data: Any, prefix: str = "", depth: int = 0) -> list[str]:
    """Config paths whose value still looks like a CONFIGURE slot."""
    if depth > 32:
        return [prefix or "configuration"]
    found: list[str] = []
    if isinstance(data, dict):
        for key, value in data.items():
            label = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, str) and _PLACEHOLDER.search(value):
                # Env-var *names* and example hostnames are slots too
                # when they literally say CONFIGURE.
                found.append(label)
            else:
                found.extend(_placeholder_slots(value, label, depth + 1))
    elif isinstance(data, list):
        for index, value in enumerate(data):
            found.extend(_placeholder_slots(value, f"{prefix}[{index}]", depth + 1))
    return found


def _secret_value_keys(data: Any, prefix: str = "", depth: int = 0) -> list[str]:
    if depth > 32:
        return []
    found: list[str] = []
    if isinstance(data, dict):
        for key, value in data.items():
            label = f"{prefix}.{key}" if prefix else str(key)
            lowered = str(key).lower()
            if _SECRET_KEY.search(lowered) and not lowered.endswith("_env"):
                if isinstance(value, str) and value.strip():
                    found.append(label)
            found.extend(_secret_value_keys(value, label, depth + 1))
    elif isinstance(data, list):
        for index, value in enumerate(data):
            found.extend(_secret_value_keys(value, f"{prefix}[{index}]", depth + 1))
    return found


def check_config_slots(
    config: dict | None, config_path: Path | None, laboratory: bool = False
) -> dict:
    if config is None:
        return _check(
            "config-slots", WARN,
            "No lab config file given; development defaults would "
            "be used. Pass the lab config before laboratory use.",
        )
    slots = _placeholder_slots(config)
    secrets = _secret_value_keys(config)
    problems = []
    if slots:
        problems.append(
            "unfilled CONFIGURE/placeholder slot(s): "
            + ", ".join(slots[:12])
        )
    if secrets:
        problems.append(
            "secret value(s) stored in the config file at "
            + ", ".join(secrets)
            + "; name an environment variable instead"
        )
    if problems:
        status = FAIL if laboratory or config.get("mode") == "laboratory" else WARN
        return _check("config-slots", status, "; ".join(problems) + ".")
    where = f" in {config_path.name}" if config_path else ""
    return _check(
        "config-slots", PASS,
        f"No unfilled CONFIGURE slots or stored secrets{where}.",
    )


def check_disk_space(path: Path, min_free_bytes: int) -> dict:
    target = path if path.exists() else path.parent
    try:
        free = shutil.disk_usage(target).free
    except OSError as exc:
        return _check("disk-space", WARN, f"Could not check disk space: {exc}")
    free_mb = free // (1024 * 1024)
    if free < min_free_bytes // 10:
        return _check(
            "disk-space", FAIL,
            f"Only {free_mb} MB free at {target}; logs and the "
            "database will fill it during an exercise.",
        )
    if free < min_free_bytes:
        return _check(
            "disk-space", WARN,
            f"{free_mb} MB free at {target}; consider freeing "
            "space before a long exercise.",
        )
    return _check("disk-space", PASS, f"{free_mb} MB free at {target}.")


def check_port(host: str, port: int) -> dict:
    if not 1 <= port <= 65535:
        return _check("console-port", FAIL, f"Port {port} is not valid.")
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.bind((host, port))
    except OSError as exc:
        return _check(
            "console-port", WARN,
            f"{host}:{port} could not be bound ({exc.strerror or exc}). "
            "The console may already be running, or another program "
            "is using the port.",
        )
    finally:
        sock.close()
    return _check(
        "console-port", PASS, f"{host}:{port} is free to bind."
    )


def _cert_expiry(cert_path: Path) -> datetime | None:
    """Expiry via the stdlib decoder when available; None if unknown."""
    decode = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decode is None:
        return None
    try:
        info = decode(str(cert_path))
        raw = info.get("notAfter")
        if not raw:
            return None
        return datetime.strptime(
            raw, "%b %d %H:%M:%S %Y %Z"
        ).replace(tzinfo=timezone.utc)
    except Exception:
        return None


def check_tls(
    config: dict | None,
    environ: Mapping[str, str],
    *,
    host: str,
    laboratory: bool,
) -> dict:
    security = {}
    if isinstance(config, dict):
        raw = config.get("security") or config.get("tls") or {}
        if isinstance(raw, dict):
            security = raw
    cert = environ.get("SOC_TLS_CERT") or security.get("tls_cert_path") \
        or security.get("cert_path") or ""
    key = environ.get("SOC_TLS_KEY") or security.get("tls_key_path") \
        or security.get("key_path") or ""
    require = bool(security.get("require_tls"))
    ca = environ.get("SOC_TLS_CA") or security.get("tls_ca_path") \
        or security.get("ca_path") or ""
    if ca and not Path(ca).is_file():
        return _check("tls", FAIL, f"TLS CA file not found: {ca}")
    remote = not _is_loopback(host)
    if bool(cert) != bool(key):
        return _check(
            "tls", FAIL,
            "TLS certificate and key must be set together "
            "(SOC_TLS_CERT / SOC_TLS_KEY).",
        )
    if not cert:
        if laboratory and remote:
            return _check(
                "tls", FAIL,
                "Laboratory mode on a non-loopback address requires "
                "TLS; passwords and session cookies would otherwise "
                "cross the management network in clear text.",
            )
        if require:
            return _check(
                "tls", FAIL,
                "security.require_tls is true but no certificate/key "
                "is configured.",
            )
        return _check(
            "tls", WARN,
            "No TLS certificate configured. That is acceptable only "
            "while the console stays on loopback (127.0.0.1).",
        )
    for label, value in (("certificate", cert), ("key", key)):
        if not Path(value).is_file():
            return _check(
                "tls", FAIL, f"TLS {label} file not found: {value}"
            )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    except (OSError, ssl.SSLError) as exc:
        return _check(
            "tls", FAIL,
            f"TLS certificate/key could not be loaded (mismatched "
            f"pair or bad file?): {exc}",
        )
    if ca:
        try:
            context.load_verify_locations(cafile=str(ca))
        except (OSError, ssl.SSLError) as exc:
            return _check(
                "tls", FAIL, f"TLS CA file could not be loaded: {exc}"
            )
    expiry = _cert_expiry(Path(cert))
    now = datetime.now(timezone.utc)
    if expiry is not None and expiry <= now:
        return _check(
            "tls", FAIL,
            f"TLS certificate expired on {expiry.date()}; re-issue "
            "it from the lab CA.",
        )
    notes = ["TLS certificate and key load correctly (TLS 1.2+)."]
    if expiry is not None:
        days = (expiry - now).days
        notes.append(f"Certificate expires in {days} day(s).")
        if days < 30:
            return _check("tls", WARN, " ".join(notes))
    if os.name == "posix":
        mode_bits = Path(key).stat().st_mode & 0o777
        if mode_bits & 0o077:
            return _check(
                "tls", WARN,
                " ".join(notes)
                + f" Private key permissions are {mode_bits:03o}; "
                "restrict it to the owner (chmod 600).",
            )
    return _check("tls", PASS, " ".join(notes))


def _db_rows(db_path: Path) -> dict[str, Any]:
    """Read-only facts about the platform database; {} when absent."""
    if not db_path.is_file():
        return {}
    facts: dict[str, Any] = {"exists": True}
    # as_uri() percent-encodes '?'/'#' in the file name so they
    # cannot smuggle URI parameters (backup.py does the same).
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    connection = sqlite3.connect(uri, uri=True)
    connection.execute("PRAGMA busy_timeout = 5000")
    connection.row_factory = sqlite3.Row
    try:
        rows = connection.execute("PRAGMA integrity_check").fetchall()
        facts["integrity_ok"] = bool(rows) and all(
            row[0] == "ok" for row in rows
        )
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        facts["tables"] = tables
        if "platform_users" in tables:
            facts["users"] = [
                dict(row)
                for row in connection.execute(
                    "SELECT username, role, password_hash, salt, "
                    "iterations FROM platform_users"
                ).fetchall()
            ]
        if "platform_settings" in tables:
            settings = {}
            for row in connection.execute(
                "SELECT key, value_json FROM platform_settings"
            ).fetchall():
                try:
                    settings[row["key"]] = json.loads(row["value_json"])
                except (TypeError, ValueError):
                    settings[row["key"]] = None
            facts["settings"] = settings
        if "mfa_enrolments" in tables:
            facts["mfa_confirmed"] = {
                row["username"]
                for row in connection.execute(
                    "SELECT username FROM mfa_enrolments "
                    "WHERE confirmed = 1"
                ).fetchall()
            }
    finally:
        connection.close()
    return facts


def _demo_password_users(users: list[dict]) -> list[str]:
    """Usernames still on a public demo password (PBKDF2 check)."""
    try:
        from .mode import DEMO_CREDENTIALS
    except Exception:
        return []
    offenders = []
    for user in users:
        password = DEMO_CREDENTIALS.get(user.get("username", ""))
        if not password:
            continue
        # A tampered iterations/salt value must not hang preflight:
        # the platform writes 200,000 iterations and a 16-byte salt.
        iterations = user.get("iterations")
        if not isinstance(iterations, int) or isinstance(iterations, bool) \
                or not 1 <= iterations <= 2_000_000:
            continue
        if not isinstance(user.get("salt"), str) or len(user["salt"]) > 128:
            continue
        try:
            digest = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode(),
                bytes.fromhex(user["salt"]),
                iterations,
            ).hex()
        except (KeyError, TypeError, ValueError):
            continue
        import hmac

        if hmac.compare_digest(digest, user.get("password_hash", "")):
            offenders.append(user["username"])
    return offenders


def check_database(db_path: Path | None, laboratory: bool) -> list[dict]:
    if db_path is None:
        return [_check(
            "database", FAIL if laboratory else WARN,
            "No database path given; user/demo checks were skipped"
            + ("; laboratory mode needs the real database checked."
               if laboratory else "."),
        )]
    if not db_path.is_file():
        status = FAIL if laboratory else WARN
        return [_check(
            "database", status,
            f"Database not found at {db_path}; run init-db and "
            "create the admin account first.",
        )]
    try:
        facts = _db_rows(db_path)
    except sqlite3.Error as exc:
        return [_check(
            "database", FAIL,
            f"Database at {db_path} could not be read: {exc}",
        )]
    checks = []
    if facts.get("integrity_ok"):
        checks.append(_check(
            "database", PASS,
            f"Database integrity check passed ({db_path.name}).",
        ))
    else:
        checks.append(_check(
            "database", FAIL,
            "Database integrity check failed; restore from a "
            "known-good backup before laboratory use.",
        ))
    if os.name == "posix":
        mode_bits = db_path.stat().st_mode & 0o777
        if mode_bits & 0o077:
            checks.append(_check(
                "database-permissions", WARN,
                f"Database permissions are {mode_bits:03o}; it "
                "holds password hashes and MFA secrets, so restrict "
                "it to the owner (chmod 600).",
            ))
    users = facts.get("users", [])
    if laboratory:
        if not any(user.get("role") == "admin" for user in users):
            checks.append(_check(
                "lab-admin", FAIL,
                "No admin user exists; create one with a strong "
                "password before laboratory mode.",
            ))
        demo_users = _demo_password_users(users)
        if demo_users:
            checks.append(_check(
                "demo-users", FAIL,
                "Demo user(s) still use public demo passwords: "
                + ", ".join(sorted(demo_users))
                + ". Change the passwords or delete the users.",
            ))
        settings = facts.get("settings", {})
        if settings.get("demo_data") or settings.get("synthetic_data"):
            checks.append(_check(
                "demo-data", FAIL,
                "Demo/synthetic data is switched on in settings; "
                "laboratory mode must refuse it.",
            ))
    return checks


def check_lab_gates(
    config: dict | None, db_path: Path | None, host: str,
    laboratory: bool = False,
) -> list[dict]:
    """Mode, isolation attestation, MFA roles, adapter TLS flags.

    ``laboratory`` is the resolved mode (config or SOC_MODE). When
    the environment forces laboratory mode, every gate below runs
    even if the config file still says development -- that mismatch
    is itself a failure, never a reason to skip the gates.
    """
    if not isinstance(config, dict):
        if laboratory:
            return [_check(
                "mode", FAIL,
                "Laboratory mode is set (SOC_MODE) but no lab config "
                "file was given; isolation, MFA and adapter gates "
                "cannot be confirmed.",
            )]
        return [_check(
            "mode", WARN,
            "Mode not confirmed from a config file; development "
            "mode (demo data allowed) is the default.",
        )]
    mode = config.get("mode") or "development"
    config_laboratory = mode == "laboratory"
    laboratory = laboratory or config_laboratory
    if laboratory and not config_laboratory:
        checks = [_check(
            "mode", FAIL,
            f"Laboratory mode is set but the config file mode is "
            f"{mode!r}; make them agree before laboratory use.",
        )]
    else:
        checks = [_check(
            "mode", PASS if laboratory else WARN,
            "Laboratory mode: demo data and mocks are refused."
            if laboratory else
            "Development mode: demo/synthetic data is allowed and must "
            "stay labelled; do not use this for a real exercise.",
        )]
    if not laboratory:
        return checks

    isolation = config.get("isolation") or {}
    problems = []
    if not str(isolation.get("verified_by") or "").strip():
        problems.append("isolation.verified_by is missing")
    if not str(isolation.get("verified_at") or "").strip():
        problems.append("isolation.verified_at is missing")
    flags = isolation.get("checks") or {}
    for name in _ISOLATION_CHECKS:
        if flags.get(name) is not True:
            problems.append(f"isolation check {name} is not confirmed")
    checks.append(_check(
        "isolation-attestation", FAIL if problems else PASS,
        "Isolation attestation incomplete: " + "; ".join(problems) + "."
        if problems else
        "Isolation attestation complete (all five checks, named "
        "checker and date).",
    ))

    bind_host = str(config.get("bind_host") or host)
    if not _is_loopback(bind_host) and not config.get(
        "allow_remote_management"
    ):
        checks.append(_check(
            "remote-management", FAIL,
            f"bind_host {bind_host} is not loopback and "
            "allow_remote_management is off.",
        ))

    for service in ("proxmox", "wazuh"):
        section = config.get(service) or {}
        if section.get("verify_tls") is False:
            checks.append(_check(
                f"{service}-tls", FAIL,
                f"{service}.verify_tls is false; TLS verification "
                "must stay on in laboratory mode (use a CA bundle).",
            ))
    if (config.get("proxmox") or {}).get("allow_insecure_dev"):
        checks.append(_check(
            "proxmox-tls", FAIL,
            "proxmox.allow_insecure_dev is on; remove it for "
            "laboratory mode.",
        ))
    sources = (config.get("ingestion") or {}).get("sources") or []
    synthetic = [
        str(source.get("name", "?"))
        for source in sources
        if isinstance(source, dict) and source.get("synthetic")
    ]
    if synthetic:
        checks.append(_check(
            "ingestion-synthetic", FAIL,
            "Synthetic ingestion source(s) in laboratory mode: "
            + ", ".join(synthetic) + ".",
        ))

    security = config.get("security") or {}
    required_roles = security.get("mfa_required_roles") or []
    if not required_roles:
        checks.append(_check(
            "mfa-roles", WARN,
            "security.mfa_required_roles is empty; consider "
            "requiring MFA for admin (and faculty) accounts.",
        ))
    elif db_path is not None and db_path.is_file():
        try:
            facts = _db_rows(db_path)
        except sqlite3.Error:
            facts = {}
        confirmed = facts.get("mfa_confirmed", set())
        missing = [
            user["username"]
            for user in facts.get("users", [])
            if user.get("role") in required_roles
            and user.get("username") not in confirmed
        ]
        checks.append(_check(
            "mfa-roles", FAIL if missing else PASS,
            "MFA is required for "
            + ", ".join(required_roles)
            + " but not confirmed for: " + ", ".join(sorted(missing)) + "."
            if missing else
            "Every user in an MFA-required role has confirmed MFA.",
        ))
    return checks


def check_web_files(root: Path) -> dict:
    missing = [
        name
        for name in ("index.html", "app.js", "styles.css")
        if not (root / "web" / name).is_file()
    ]
    if missing:
        return _check(
            "web-console", FAIL,
            "Web console file(s) missing: " + ", ".join(missing) + ".",
        )
    return _check("web-console", PASS, "Web console files are present.")


# ----------------------------------------------------------------------
# Entry points
# ----------------------------------------------------------------------


def run_doctor(
    root: str | Path | None = None,
    *,
    config_path: str | Path | None = None,
    config: dict | None = None,
    db_path: str | Path | None = None,
    host: str = "127.0.0.1",
    port: int = 8765,
    manifest_path: str | Path | None = None,
    environ: Mapping[str, str] | None = None,
    min_free_bytes: int = 500 * 1024 * 1024,
    check_port_available: bool = True,
) -> dict:
    """Run every preflight check; returns a JSON-safe result dict."""
    root_path = Path(root) if root else _REPO_ROOT
    env = os.environ if environ is None else environ
    config_file = Path(config_path) if config_path else None
    config_error = None
    if config is None and config_file is not None:
        try:
            config = json.loads(config_file.read_text(encoding="utf-8"))
            if not isinstance(config, dict):
                config_error = "config file must contain a JSON object"
                config = None
        except (OSError, json.JSONDecodeError) as exc:
            config_error = f"config file could not be read: {exc}"
    laboratory = bool(
        isinstance(config, dict) and config.get("mode") == "laboratory"
    ) or str(env.get("SOC_MODE", "")).lower() == "laboratory"
    bind_host = host
    if isinstance(config, dict) and config.get("bind_host"):
        bind_host = str(config["bind_host"])
    database = Path(db_path) if db_path else None

    checks = [
        check_python(),
        check_stdlib_only(root_path),
        check_dependency_manifest(root_path),
        check_manifest_hashes(
            root_path, Path(manifest_path) if manifest_path else None,
            laboratory=laboratory,
        ),
        check_web_files(root_path),
    ]
    if config_error:
        checks.append(_check("config", FAIL, config_error + "."))
    checks.append(check_config_slots(config, config_file, laboratory))
    checks.extend(check_lab_gates(config, database, bind_host, laboratory))
    checks.extend(check_database(database, laboratory))
    checks.append(check_tls(
        config, env, host=bind_host, laboratory=laboratory
    ))
    checks.append(check_disk_space(
        database.parent if database else root_path, min_free_bytes
    ))
    if check_port_available:
        checks.append(check_port(bind_host, port))

    summary = {PASS: 0, WARN: 0, FAIL: 0}
    for item in checks:
        summary[item["status"]] += 1
    return {
        "ok": summary[FAIL] == 0,
        "mode": "laboratory" if laboratory else "development",
        "checks": checks,
        "summary": summary,
    }


def format_report(result: dict) -> str:
    """Plain-English report a person can read in a terminal."""
    lines = [
        "SOC Platform doctor (offline preflight)",
        f"Mode: {result.get('mode', 'development')}",
        "",
    ]
    labels = {PASS: "PASS", WARN: "WARN", FAIL: "FAIL"}
    for item in result.get("checks", []):
        lines.append(
            f"[{labels.get(item['status'], '?')}] "
            f"{item['name']}: {item['detail']}"
        )
    summary = result.get("summary", {})
    lines.append("")
    lines.append(
        f"Result: {summary.get(PASS, 0)} passed, "
        f"{summary.get(WARN, 0)} warning(s), "
        f"{summary.get(FAIL, 0)} failure(s)."
    )
    if summary.get(FAIL):
        lines.append(
            "Do not start laboratory mode until every FAIL is fixed."
        )
    elif summary.get(WARN):
        lines.append("No failures; review the warnings before the lab.")
    else:
        lines.append("All checks passed.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="soc doctor",
        description="Offline preflight checks for the SOC Platform.",
    )
    parser.add_argument("--root", default=None,
                        help="repository root (default: this package)")
    parser.add_argument("--config", default=None,
                        help="lab config JSON file")
    parser.add_argument("--db", default=None, help="platform database")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--manifest", default=None,
                        help="checksums.sha256 manifest")
    parser.add_argument("--json", action="store_true",
                        help="print JSON instead of plain English")
    args = parser.parse_args(argv)
    result = run_doctor(
        args.root,
        config_path=args.config,
        db_path=args.db,
        host=args.host,
        port=args.port,
        manifest_path=args.manifest,
    )
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(format_report(result))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
