"""MFA tests: TOTP vectors, recovery codes, enrolment, sessions.

All accounts and codes here are fictional. TOTP vectors are the
published RFC 6238 test values.
"""

import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import helpers  # noqa: F401  (path setup)
from soc import mfa
from soc.mfa import MfaStore
from soc.platform import Platform

# RFC 6238 SHA1 secret: ASCII "12345678901234567890" in base32.
RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
RFC_VECTORS = [
    (59, "94287082"),
    (1111111109, "07081804"),
    (1111111111, "14050471"),
    (1234567890, "89005924"),
    (2000000000, "69279037"),
    (20000000000, "65353130"),
]


class TotpPrimitiveTests(unittest.TestCase):
    def test_rfc6238_vectors(self):
        for at_time, expected in RFC_VECTORS:
            self.assertEqual(
                mfa.totp(RFC_SECRET, at_time, digits=8), expected, at_time
            )
        self.assertEqual(mfa.totp(RFC_SECRET, 59), "287082")

    def test_secret_generation_and_provisioning_uri(self):
        secret = mfa.generate_secret()
        self.assertEqual(len(secret), 32)
        self.assertNotEqual(secret, mfa.generate_secret())
        uri = mfa.provisioning_uri(secret, "student.one")
        self.assertTrue(uri.startswith("otpauth://totp/"))
        self.assertIn(f"secret={secret}", uri)
        self.assertIn("issuer=SOC%20Cyber%20Range", uri)
        self.assertIn("digits=6", uri)
        self.assertIn("period=30", uri)
        with self.assertRaises(ValueError):
            mfa.totp("not!base32", 59)
        with self.assertRaises(ValueError):
            mfa.generate_secret(4)

    def test_verify_window(self):
        code = mfa.totp(RFC_SECRET, 300)
        self.assertTrue(mfa.verify_totp(RFC_SECRET, code, 300, window=0))
        self.assertTrue(mfa.verify_totp(RFC_SECRET, code, 330))  # next step
        self.assertTrue(mfa.verify_totp(RFC_SECRET, code, 270))  # previous
        self.assertFalse(mfa.verify_totp(RFC_SECRET, code, 360))
        self.assertFalse(mfa.verify_totp(RFC_SECRET, code, 330, window=0))
        self.assertFalse(mfa.verify_totp(RFC_SECRET, "000000", 300)
                         and code == "000000")
        self.assertFalse(mfa.verify_totp(RFC_SECRET, "12345", 300))
        self.assertFalse(mfa.verify_totp(RFC_SECRET, None, 300))
        self.assertTrue(
            mfa.verify_totp(RFC_SECRET, f" {code[:3]} {code[3:]} ", 300)
        )

    def test_recovery_code_primitives(self):
        codes = mfa.generate_recovery_codes()
        self.assertEqual(len(codes), 10)
        self.assertEqual(len(set(codes)), 10)
        for code in codes:
            self.assertRegex(code, r"^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$")
        hashes = [mfa.hash_recovery_code(code) for code in codes]
        self.assertTrue(mfa.verify_recovery_code(codes[0], hashes))
        self.assertTrue(
            mfa.verify_recovery_code(codes[0].lower().replace("-", ""), hashes)
        )
        self.assertFalse(mfa.verify_recovery_code("AAAA-AAAA-AAAA", hashes))
        self.assertNotIn(codes[0], hashes)


class MfaStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "mfa.db"
        self.store = MfaStore(self.db_path)
        self.at = 1_700_000_000

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def enrol_and_confirm(self, username="student.one"):
        enrolment = self.store.enrol(username)
        code = mfa.totp(enrolment["secret"], self.at)
        outcome = self.store.confirm_enrolment(username, code, self.at)
        self.assertTrue(outcome["confirmed"], outcome)
        return enrolment

    def test_enrol_confirm_verify_flow(self):
        enrolment = self.store.enrol("student.one")
        self.assertTrue(enrolment["secret"])
        self.assertEqual(len(enrolment["recovery_codes"]), 10)
        self.assertIn("otpauth://", enrolment["provisioning_uri"])
        self.assertTrue(self.store.is_enrolled("student.one"))
        self.assertFalse(self.store.is_confirmed("student.one"))
        # Unconfirmed enrolments never verify.
        code = mfa.totp(enrolment["secret"], self.at)
        self.assertFalse(
            self.store.verify("student.one", code, self.at)["verified"]
        )
        # Wrong confirmation code fails, right code confirms.
        bad = "000000" if code != "000000" else "111111"
        self.assertFalse(
            self.store.confirm_enrolment("student.one", bad, self.at)["confirmed"]
        )
        outcome = self.store.confirm_enrolment("student.one", code, self.at)
        self.assertEqual(outcome["result"], "success")
        self.assertTrue(self.store.is_confirmed("student.one"))
        verified = self.store.verify("student.one", code, self.at)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["method"], "totp")
        # Secret is never returned again.
        status = self.store.status("student.one")
        self.assertNotIn("secret", status)
        self.assertTrue(status["confirmed"])
        self.assertEqual(status["recovery_codes_remaining"], 10)

    def test_recovery_codes_single_use_and_hashed_at_rest(self):
        enrolment = self.enrol_and_confirm()
        recovery = enrolment["recovery_codes"][0]
        outcome = self.store.verify("student.one", recovery, self.at)
        self.assertTrue(outcome["verified"])
        self.assertEqual(outcome["method"], "recovery_code")
        # Second use of the same code fails.
        self.assertFalse(
            self.store.verify("student.one", recovery, self.at)["verified"]
        )
        self.assertEqual(
            self.store.status("student.one")["recovery_codes_remaining"], 9
        )
        raw = sqlite3.connect(self.db_path)
        stored = [
            row[0] for row in raw.execute(
                "SELECT code_hash FROM mfa_recovery_codes"
            ).fetchall()
        ]
        raw.close()
        for code in enrolment["recovery_codes"]:
            self.assertNotIn(code, stored)
            self.assertNotIn(code.replace("-", ""), stored)
        self.assertIn(mfa.hash_recovery_code(recovery), stored)

    def test_reenrol_rules_disable_and_admin_reset(self):
        first = self.store.enrol("student.one")
        # Replacing a pending enrolment is allowed and changes secret.
        second = self.store.enrol("student.one")
        self.assertNotEqual(first["secret"], second["secret"])
        code = mfa.totp(second["secret"], self.at)
        self.store.confirm_enrolment("student.one", code, self.at)
        # A confirmed enrolment cannot be silently replaced.
        with self.assertRaises(ValueError):
            self.store.enrol("student.one")
        self.assertTrue(self.store.disable("student.one")["removed"])
        self.assertFalse(self.store.is_enrolled("student.one"))
        self.assertFalse(self.store.disable("student.one")["removed"])

        self.enrol_and_confirm("faculty.one")
        reset = self.store.admin_reset("faculty.one")
        self.assertTrue(reset["removed"])
        self.assertEqual(reset["action"], "mfa_admin_reset")
        self.assertFalse(self.store.is_confirmed("faculty.one"))
        self.assertEqual(
            self.store.verify("faculty.one", "123456", self.at)["detail"],
            "not_enrolled",
        )

    def test_unknown_user_and_validation(self):
        self.assertFalse(self.store.is_enrolled("nobody"))
        self.assertFalse(
            self.store.confirm_enrolment("nobody", "123456")["confirmed"]
        )
        with self.assertRaises(ValueError):
            self.store.enrol("bad name!")


class SessionSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "platform.db"
        self.platform = Platform(self.db_path)
        self.platform.create_user("faculty.one", "password-123", "faculty")
        self.platform.create_user("student.one", "password-123", "student")
        self.token = self.platform.authenticate("faculty.one", "password-123")
        sessions = self.platform.list_sessions("faculty.one")
        self.created = datetime.fromisoformat(sessions[0]["created_at"])

    def tearDown(self):
        self.platform.close()
        self.tmp.cleanup()

    def test_new_roles_accepted(self):
        roles = {user["role"] for user in self.platform.list_users()}
        self.assertEqual(roles, {"faculty", "student"})
        self.assertEqual(
            self.platform.user_for_token(
                self.platform.authenticate("student.one", "password-123")
            ),
            {"username": "student.one", "role": "student"},
        )

    def test_idle_timeout_and_last_seen_update(self):
        # Active at +29 minutes: still valid, last_seen moves.
        moment = self.created + timedelta(minutes=29)
        self.assertIsNotNone(self.platform.user_for_token(self.token, now=moment))
        session = self.platform.list_sessions("faculty.one")[0]
        self.assertEqual(
            datetime.fromisoformat(session["last_seen_at"]), moment
        )
        self.assertNotIn("token_hash", session)
        # Another 29 minutes of activity keeps it alive...
        moment += timedelta(minutes=29)
        self.assertIsNotNone(self.platform.user_for_token(self.token, now=moment))
        # ...but 31 idle minutes ends it, and the row is deleted.
        moment += timedelta(minutes=31)
        self.assertIsNone(self.platform.user_for_token(self.token, now=moment))
        self.assertEqual(self.platform.list_sessions("faculty.one"), [])

    def test_absolute_timeout_despite_activity(self):
        moment = self.created
        # Stay active every 20 minutes up to just before 12 hours.
        for _ in range(35):
            moment += timedelta(minutes=20)
            self.assertIsNotNone(
                self.platform.user_for_token(self.token, now=moment)
            )
        moment = self.created + timedelta(hours=12, minutes=1)
        self.assertIsNone(self.platform.user_for_token(self.token, now=moment))

    def test_custom_limits_and_validation(self):
        moment = self.created + timedelta(minutes=45)
        self.assertIsNone(self.platform.user_for_token(self.token, now=moment))
        token = self.platform.authenticate("faculty.one", "password-123")
        created = datetime.fromisoformat(
            self.platform.list_sessions("faculty.one")[-1]["created_at"]
        )
        self.assertIsNotNone(
            self.platform.user_for_token(
                token, idle_minutes=60, now=created + timedelta(minutes=45)
            )
        )
        with self.assertRaises(ValueError):
            self.platform.user_for_token(token, idle_minutes=0)
        with self.assertRaises(ValueError):
            self.platform.user_for_token(token, now="not a time")

    def test_revoke_all_sessions_with_exception(self):
        other = self.platform.authenticate("faculty.one", "password-123")
        third = self.platform.authenticate("faculty.one", "password-123")
        self.assertNotEqual(len({self.token, other, third}), 1)  # rotation
        removed = self.platform.revoke_all_sessions(
            "faculty.one", except_token=third
        )
        self.assertEqual(removed, 2)
        self.assertIsNone(self.platform.user_for_token(self.token))
        self.assertIsNotNone(self.platform.user_for_token(third))
        self.assertEqual(self.platform.revoke_all_sessions("faculty.one"), 1)
        self.assertEqual(self.platform.revoke_all_sessions("faculty.one"), 0)

    def test_migration_from_old_sessions_table(self):
        # A database from before last_seen_at existed still opens.
        old_path = Path(self.tmp.name) / "old.db"
        raw = sqlite3.connect(old_path)
        raw.executescript(
            """
            CREATE TABLE platform_users (
                username TEXT PRIMARY KEY, role TEXT NOT NULL,
                password_hash TEXT NOT NULL, salt TEXT NOT NULL,
                iterations INTEGER NOT NULL, created_at TEXT NOT NULL
            );
            CREATE TABLE platform_sessions (
                token_hash TEXT PRIMARY KEY, username TEXT NOT NULL,
                created_at TEXT NOT NULL, expires_at TEXT NOT NULL
            );
            """
        )
        raw.commit()
        raw.close()
        platform = Platform(old_path)
        try:
            platform.create_user("admin.one", "password-123", "admin")
            token = platform.authenticate("admin.one", "password-123")
            self.assertIsNotNone(platform.user_for_token(token))
            columns = {
                row[1] for row in sqlite3.connect(old_path).execute(
                    "PRAGMA table_info(platform_sessions)"
                ).fetchall()
            }
            self.assertIn("last_seen_at", columns)
            self.assertTrue(
                platform.list_sessions("admin.one")[0]["last_seen_at"]
            )
        finally:
            platform.close()

    def test_now_accepts_iso_text_and_naive_datetime(self):
        moment = self.created + timedelta(minutes=5)
        self.assertIsNotNone(
            self.platform.user_for_token(self.token, now=moment.isoformat())
        )
        naive = moment.replace(tzinfo=None) + timedelta(minutes=5)
        self.assertIsNotNone(
            self.platform.user_for_token(self.token, now=naive)
        )
        self.assertEqual(
            datetime.now(timezone.utc).tzinfo, timezone.utc
        )



class TotpInputValidationTests(unittest.TestCase):
    def test_non_finite_time_and_bad_digits_are_value_errors(self):
        for bad_time in (float("inf"), float("-inf"), float("nan")):
            with self.assertRaises(ValueError):
                mfa.totp(RFC_SECRET, bad_time)
            with self.assertRaises(ValueError):
                mfa.verify_totp(RFC_SECRET, "123456", bad_time)
        for bad_digits in (6.0, True, "6", 5):
            with self.assertRaises(ValueError):
                mfa.totp(RFC_SECRET, 59, digits=bad_digits)
        with self.assertRaises(ValueError):
            mfa.provisioning_uri(RFC_SECRET, "user", digits=6.0)
        with self.assertRaises(ValueError):
            mfa.provisioning_uri(RFC_SECRET, "user", period=0)

if __name__ == "__main__":
    unittest.main()
