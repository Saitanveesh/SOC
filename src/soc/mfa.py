"""Multi-factor authentication: TOTP codes and recovery codes.

Time-based one-time passwords follow RFC 6238 (HOTP from RFC 4226
with a time counter), using only the standard library: HMAC-SHA1,
base32 secrets and constant-time code comparison. Any standard
authenticator app can use the provisioning URI.

Storage notes (read before deployment):

* The TOTP secret must be stored so the server can check codes, so
  it is kept in the local SQLite database. Protect that database
  file with operating-system file permissions (this module tries to
  set owner-only ``0600`` permissions on the file) and include it in
  the same backup protection as the rest of the platform database.
  Anyone who can read the database file can generate valid codes.
* Recovery codes are different: only their SHA-256 hashes are
  stored, each code works once, and the plain codes are shown once
  at enrolment and never returned again.
* The secret is returned once, by :meth:`MfaStore.enrol`, and never
  by any later call.

Everything is local and offline. Return values are plain dicts with
``action``/``result`` fields so the caller can write audit entries
without this module knowing about the audit log.
"""

from __future__ import annotations

import base64
import hashlib
import math
import hmac
import os
import re
import secrets
import sqlite3
import struct
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote

DEFAULT_ISSUER = "SOC Cyber Range"
DEFAULT_DIGITS = 6
DEFAULT_PERIOD = 30
RECOVERY_CODE_COUNT = 10

_USERNAME = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
# Unambiguous alphabet for recovery codes (no 0/O, 1/I/L confusion).
_RECOVERY_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS mfa_enrolments (
    username TEXT PRIMARY KEY,
    secret TEXT NOT NULL,
    confirmed INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    confirmed_at TEXT
);
CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
    username TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    used_at TEXT,
    PRIMARY KEY (username, code_hash)
);
CREATE INDEX IF NOT EXISTS idx_mfa_recovery_user
    ON mfa_recovery_codes (username, used_at);
CREATE TABLE IF NOT EXISTS mfa_used_counters (
    username TEXT PRIMARY KEY,
    last_counter INTEGER NOT NULL,
    used_at TEXT NOT NULL
);
"""


def _now_text() -> str:
    return datetime.now(timezone.utc).isoformat()


def _check_username(username: Any) -> str:
    if not isinstance(username, str) or not _USERNAME.match(username.strip()):
        raise ValueError(
            "username may use letters, digits, dots, dashes and "
            "underscores (up to 64 characters)"
        )
    return username.strip()


def _epoch(at_time: Any) -> float:
    """Accept epoch seconds or a datetime; default to now."""
    if at_time is None:
        return time.time()
    if isinstance(at_time, datetime):
        if at_time.tzinfo is None:
            at_time = at_time.replace(tzinfo=timezone.utc)
        return at_time.timestamp()
    if isinstance(at_time, bool) or not isinstance(at_time, (int, float)):
        raise ValueError("at_time must be epoch seconds or a datetime")
    if not math.isfinite(at_time):
        raise ValueError("at_time must be a finite epoch time")
    return float(at_time)


def _decode_secret(secret: str) -> bytes:
    if not isinstance(secret, str) or not secret.strip():
        raise ValueError("secret must not be empty")
    if len(secret) > 256:
        raise ValueError("secret is too long")
    cleaned = re.sub(r"[\s\-]", "", secret).upper()
    cleaned += "=" * (-len(cleaned) % 8)
    try:
        return base64.b32decode(cleaned)
    except (ValueError, base64.binascii.Error):
        raise ValueError("secret is not valid base32") from None


# -- TOTP primitives ---------------------------------------------------


def generate_secret(num_bytes: int = 20) -> str:
    """A new random base32 TOTP secret (160 bits by default)."""
    if (
        not isinstance(num_bytes, int)
        or isinstance(num_bytes, bool)
        or not 10 <= num_bytes <= 64
    ):
        raise ValueError("num_bytes must be a whole number from 10 to 64")
    return base64.b32encode(secrets.token_bytes(num_bytes)).decode().rstrip("=")


def totp(
    secret: str,
    at_time: Any = None,
    *,
    digits: int = DEFAULT_DIGITS,
    period: int = DEFAULT_PERIOD,
) -> str:
    """The TOTP code for ``secret`` at ``at_time`` (RFC 6238, SHA1)."""
    if isinstance(digits, bool) or not isinstance(digits, int) \
            or digits not in (6, 7, 8):
        raise ValueError("digits must be 6, 7 or 8")
    if (
        not isinstance(period, int)
        or isinstance(period, bool)
        or period <= 0
    ):
        raise ValueError("period must be a positive whole number of seconds")
    counter = int(_epoch(at_time)) // period
    if counter < 0:
        raise ValueError("at_time must not be before the epoch")
    digest = hmac.new(
        _decode_secret(secret), struct.pack(">Q", counter), hashlib.sha1
    ).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def verify_totp(
    secret: str,
    code: Any,
    at_time: Any = None,
    *,
    window: int = 1,
    digits: int = DEFAULT_DIGITS,
    period: int = DEFAULT_PERIOD,
) -> bool:
    """True when ``code`` matches within ``window`` steps either side.

    A window of 1 (the default) accepts the previous, current and
    next 30-second codes, which covers small clock differences.
    Comparison is constant-time for every candidate.
    """
    return _matched_counter(
        secret, code, at_time, window=window, digits=digits, period=period
    ) is not None


def _matched_counter(
    secret: str,
    code: Any,
    at_time: Any = None,
    *,
    window: int = 1,
    digits: int = DEFAULT_DIGITS,
    period: int = DEFAULT_PERIOD,
) -> int | None:
    """The time counter ``code`` matches, or None (constant-time)."""
    if (
        not isinstance(window, int)
        or isinstance(window, bool)
        or not 0 <= window <= 5
    ):
        raise ValueError("window must be a whole number from 0 to 5")
    if not isinstance(code, str):
        return None
    candidate = re.sub(r"\s", "", code)
    if len(candidate) != digits or not candidate.isdigit():
        return None
    moment = _epoch(at_time)
    matched: int | None = None
    for step in range(-window, window + 1):
        expected = totp(
            secret, moment + step * period, digits=digits, period=period
        )
        # Compare every candidate; do not stop early on a match.
        if hmac.compare_digest(candidate, expected):
            matched = int(moment + step * period) // period
    return matched


def provisioning_uri(
    secret: str,
    username: str,
    issuer: str = DEFAULT_ISSUER,
    *,
    digits: int = DEFAULT_DIGITS,
    period: int = DEFAULT_PERIOD,
) -> str:
    """An ``otpauth://`` URI an authenticator app can enrol from."""
    username = _check_username(username)
    if not isinstance(issuer, str) or not issuer.strip():
        raise ValueError("issuer must not be empty")
    issuer = issuer.strip()
    if isinstance(digits, bool) or not isinstance(digits, int) \
            or digits not in (6, 7, 8):
        raise ValueError("digits must be 6, 7 or 8")
    if isinstance(period, bool) or not isinstance(period, int) \
            or not 1 <= period <= 3600:
        raise ValueError("period must be 1 to 3600 seconds")
    _decode_secret(secret)  # fail early on a bad secret
    label = quote(f"{issuer}:{username}", safe="")
    return (
        f"otpauth://totp/{label}"
        f"?secret={quote(re.sub(r'[\\s\\-]', '', secret).upper(), safe='')}"
        f"&issuer={quote(issuer, safe='')}"
        f"&algorithm=SHA1&digits={digits}&period={period}"
    )


# -- recovery codes -----------------------------------------------------


def _normalise_recovery(code: Any) -> str:
    if not isinstance(code, str) or len(code) > 128:
        return ""
    return re.sub(r"[\s\-]", "", code).upper()


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    """New formatted recovery codes, e.g. ``ABCD-EFGH-JKMN``."""
    if (
        not isinstance(count, int)
        or isinstance(count, bool)
        or not 1 <= count <= 50
    ):
        raise ValueError("count must be a whole number from 1 to 50")
    codes: list[str] = []
    while len(codes) < count:
        raw = "".join(
            secrets.choice(_RECOVERY_ALPHABET) for _ in range(12)
        )
        formatted = f"{raw[0:4]}-{raw[4:8]}-{raw[8:12]}"
        if formatted not in codes:
            codes.append(formatted)
    return codes


def hash_recovery_code(code: str) -> str:
    """SHA-256 hash of a recovery code; only this is ever stored."""
    normalised = _normalise_recovery(code)
    if not normalised:
        raise ValueError("recovery code must not be empty")
    return hashlib.sha256(normalised.encode()).hexdigest()


def verify_recovery_code(code: Any, stored_hashes: Iterable[str]) -> bool:
    """True when ``code`` matches one of the stored hashes.

    This only checks; :meth:`MfaStore.verify` also consumes the code
    so it cannot be used a second time.
    """
    normalised = _normalise_recovery(code)
    if not normalised:
        return False
    digest = hashlib.sha256(normalised.encode()).hexdigest()
    matched = False
    for stored in stored_hashes:
        if isinstance(stored, str) and hmac.compare_digest(digest, stored):
            matched = True
    return matched


# -- stored enrolments ---------------------------------------------------


class MfaStore:
    """TOTP enrolments and recovery-code hashes in the local database.

    The secret is stored in this database (see the module docstring:
    protect the file with permissions); recovery codes are stored
    only as hashes. The secret leaves this class exactly once, in
    the :meth:`enrol` result.
    """

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:" and self.db_path.parent != Path(""):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout = 5000")
        self._db.executescript(_SCHEMA)
        self._db.commit()
        self._restrict_permissions()

    def _restrict_permissions(self) -> None:
        """Best effort: owner-only database file (it holds secrets)."""
        if str(self.db_path) == ":memory:":
            return
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass  # e.g. Windows; the deployment guide covers ACLs.

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> "MfaStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _row(self, username: str) -> sqlite3.Row | None:
        return self._db.execute(
            "SELECT * FROM mfa_enrolments WHERE username = ?", (username,)
        ).fetchone()

    def enrol(self, username: str, issuer: str = DEFAULT_ISSUER) -> dict:
        """Start enrolment; returns secret + recovery codes, once only.

        Re-enrolling replaces an unconfirmed enrolment. A confirmed
        enrolment must be disabled or admin-reset first, so a stolen
        session cannot silently swap the second factor.
        """
        username = _check_username(username)
        if not isinstance(issuer, str) or not issuer.strip():
            raise ValueError("issuer must not be empty")
        with self._lock:
            row = self._row(username)
            if row is not None and row["confirmed"]:
                raise ValueError(
                    "MFA is already set up for this user; disable it or "
                    "ask an admin to reset it before enrolling again"
                )
            secret = generate_secret()
            recovery_codes = generate_recovery_codes()
            now = _now_text()
            with self._db:
                self._db.execute(
                    "DELETE FROM mfa_recovery_codes WHERE username = ?",
                    (username,),
                )
                self._db.execute(
                    "DELETE FROM mfa_used_counters WHERE username = ?",
                    (username,),
                )
                self._db.execute(
                    "INSERT INTO mfa_enrolments (username, secret, "
                    "confirmed, created_at, confirmed_at) "
                    "VALUES (?, ?, 0, ?, NULL) "
                    "ON CONFLICT(username) DO UPDATE SET "
                    "secret = excluded.secret, confirmed = 0, "
                    "created_at = excluded.created_at, confirmed_at = NULL",
                    (username, secret, now),
                )
                self._db.executemany(
                    "INSERT INTO mfa_recovery_codes (username, code_hash, "
                    "created_at, used_at) VALUES (?, ?, ?, NULL)",
                    [
                        (username, hash_recovery_code(code), now)
                        for code in recovery_codes
                    ],
                )
            return {
                "username": username,
                "secret": secret,
                "provisioning_uri": provisioning_uri(secret, username, issuer),
                "recovery_codes": recovery_codes,
                "confirmed": False,
                "action": "mfa_enrol",
                "result": "pending_confirmation",
                "detail": (
                    "Secret and recovery codes are shown once. Confirm "
                    "with a code from the authenticator app to finish."
                ),
            }

    def confirm_enrolment(
        self, username: str, code: Any, at_time: Any = None
    ) -> dict:
        """Confirm a pending enrolment with a first TOTP code."""
        username = _check_username(username)
        with self._lock:
            row = self._row(username)
            if row is None:
                return self._outcome(
                    username, "mfa_confirm", False, "not_enrolled"
                )
            if row["confirmed"]:
                return self._outcome(
                    username, "mfa_confirm", True, "already_confirmed"
                )
            if not verify_totp(row["secret"], code, at_time):
                return self._outcome(
                    username, "mfa_confirm", False, "invalid_code"
                )
            with self._db:
                self._db.execute(
                    "UPDATE mfa_enrolments SET confirmed = 1, "
                    "confirmed_at = ? WHERE username = ?",
                    (_now_text(), username),
                )
            return self._outcome(username, "mfa_confirm", True, "confirmed")

    @staticmethod
    def _outcome(
        username: str, action: str, ok: bool, detail: str,
        method: str | None = None,
    ) -> dict:
        outcome = {
            "username": username,
            "action": action,
            "result": "success" if ok else "failure",
            "detail": detail,
        }
        if action == "mfa_confirm":
            outcome["confirmed"] = ok
        if action == "mfa_verify":
            outcome["verified"] = ok
            outcome["method"] = method
        return outcome

    def is_enrolled(self, username: str) -> bool:
        """True when an enrolment record exists (confirmed or not)."""
        with self._lock:
            return self._row(_check_username(username)) is not None

    def is_confirmed(self, username: str) -> bool:
        """True when MFA is active and must be checked at login."""
        with self._lock:
            row = self._row(_check_username(username))
            return bool(row and row["confirmed"])

    def status(self, username: str) -> dict:
        """Enrolment state for display; never contains the secret."""
        username = _check_username(username)
        with self._lock:
            row = self._row(username)
            remaining = self._db.execute(
                "SELECT COUNT(*) AS n FROM mfa_recovery_codes "
                "WHERE username = ? AND used_at IS NULL",
                (username,),
            ).fetchone()["n"]
            return {
                "username": username,
                "enrolled": row is not None,
                "confirmed": bool(row and row["confirmed"]),
                "created_at": row["created_at"] if row else None,
                "confirmed_at": row["confirmed_at"] if row else None,
                "recovery_codes_remaining": remaining,
            }

    def verify(
        self, username: str, code_or_recovery: Any, at_time: Any = None
    ) -> dict:
        """Check a TOTP code or a recovery code for a confirmed user.

        A recovery code is consumed on use and cannot work twice.
        A TOTP code is likewise single-use: the matched time counter
        is recorded per user (``mfa_used_counters``) and any code
        from that counter or an earlier one is refused as a replay,
        even inside the +/-1 step clock-skew window. (Confirming an
        enrolment does not consume its code, so the same code may
        still be used for the first login; that login consumes it.)
        Unconfirmed or missing enrolments never verify.
        """
        username = _check_username(username)
        with self._lock:
            row = self._row(username)
            if row is None:
                return self._outcome(
                    username, "mfa_verify", False, "not_enrolled"
                )
            if not row["confirmed"]:
                return self._outcome(
                    username, "mfa_verify", False, "not_confirmed"
                )
            counter = _matched_counter(
                row["secret"], code_or_recovery, at_time
            )
            if counter is not None:
                with self._db:
                    cursor = self._db.execute(
                        "INSERT INTO mfa_used_counters "
                        "(username, last_counter, used_at) "
                        "VALUES (?, ?, ?) "
                        "ON CONFLICT(username) DO UPDATE SET "
                        "last_counter = excluded.last_counter, "
                        "used_at = excluded.used_at "
                        "WHERE excluded.last_counter > "
                        "mfa_used_counters.last_counter",
                        (username, counter, _now_text()),
                    )
                if cursor.rowcount > 0:
                    return self._outcome(
                        username, "mfa_verify", True,
                        "totp_accepted", "totp",
                    )
                return self._outcome(
                    username, "mfa_verify", False, "replayed_code",
                    "totp",
                )
            normalised = _normalise_recovery(code_or_recovery)
            if normalised:
                digest = hashlib.sha256(normalised.encode()).hexdigest()
                with self._db:
                    cursor = self._db.execute(
                        "UPDATE mfa_recovery_codes SET used_at = ? "
                        "WHERE username = ? AND code_hash = ? "
                        "AND used_at IS NULL",
                        (_now_text(), username, digest),
                    )
                if cursor.rowcount > 0:
                    return self._outcome(
                        username, "mfa_verify", True,
                        "recovery_code_accepted", "recovery_code",
                    )
            return self._outcome(
                username, "mfa_verify", False, "invalid_code"
            )

    def _remove(self, username: str, action: str) -> dict:
        username = _check_username(username)
        with self._lock:
            with self._db:
                self._db.execute(
                    "DELETE FROM mfa_recovery_codes WHERE username = ?",
                    (username,),
                )
                self._db.execute(
                    "DELETE FROM mfa_used_counters WHERE username = ?",
                    (username,),
                )
                cursor = self._db.execute(
                    "DELETE FROM mfa_enrolments WHERE username = ?",
                    (username,),
                )
            removed = cursor.rowcount > 0
            return {
                "username": username,
                "action": action,
                "result": "success" if removed else "failure",
                "detail": "removed" if removed else "not_enrolled",
                "removed": removed,
            }

    def disable(self, username: str) -> dict:
        """Remove the user's MFA enrolment (user-initiated)."""
        return self._remove(username, "mfa_disable")

    def admin_reset(self, username: str) -> dict:
        """Remove the user's MFA enrolment (admin-initiated reset).

        The user must enrol again before MFA protects the account;
        the caller should audit who asked for the reset.
        """
        return self._remove(username, "mfa_admin_reset")
