"""Retention archival and verified backup/restore tests.

All data is synthetic and lives in temporary directories. The
restore drill seeds through the real Platform/EventStore APIs,
backs up, destroys the database, restores, and compares counts and
content -- the same steps an operator would run after a failure.
"""

import gzip
import hashlib
import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

import helpers  # noqa: F401  (sets up sys.path)
from soc.backup import create_backup, restore_backup, verify_backup
from soc.platform import Platform
from soc.retention import (
    DEFAULT_POLICY,
    archive_old_events,
    storage_stats,
    validate_policy,
    verify_archive,
)
from soc.storage import EventStore

NOW = datetime(2027, 1, 1, tzinfo=timezone.utc)


def event(event_id, timestamp, kind="endpoint_event", **overrides):
    record = {
        "kind": kind,
        "event_id": event_id,
        "exercise_id": "EX-TEST-001",
        "instance_id": "PTI-01",
        "timestamp": timestamp,
        "role": "victim",
        "event_type": "authentication_failure",
        "summary": f"Synthetic event {event_id}",
        "severity": "medium",
        "source": "wazuh",
        "synthetic": True,
    }
    if kind == "network_event":
        record = {
            "kind": kind,
            "event_id": event_id,
            "exercise_id": "EX-TEST-001",
            "instance_id": "PTI-01",
            "timestamp": timestamp,
            "source_role": "attacker",
            "destination_role": "victim",
            "protocol": "tcp",
            "summary": f"Synthetic network event {event_id}",
            "severity": "high",
            "source": "suricata",
            "synthetic": True,
        }
    if kind == "security_alert":
        record = {
            "kind": kind,
            "alert_id": event_id,
            "exercise_id": "EX-TEST-001",
            "instance_id": "PTI-01",
            "timestamp": timestamp,
            "title": f"Synthetic alert {event_id}",
            "severity": "high",
            "evidence_event_ids": [],
            "status": "open",
            "source": "wazuh",
            "synthetic": True,
        }
    record.update(overrides)
    return record


class RetentionCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = self.root / "soc.db"
        self.archive_dir = self.root / "archive"
        store = EventStore(self.db)
        outcome = store.insert_many([
            event("EVT-OLD-1", "2026-01-01T10:00:00+00:00"),
            event("EVT-OLD-2", "2026-02-01T10:00:00+00:00",
                  kind="network_event"),
            event("EVT-NEW-1", "2026-12-20T10:00:00+00:00"),
            event("ALERT-OLD-1", "2025-01-01T10:00:00+00:00",
                  kind="security_alert"),
            event("ALERT-KEPT", "2026-06-01T10:00:00+00:00",
                  kind="security_alert"),
            event("ALERT-INCIDENT", "2024-01-01T10:00:00+00:00",
                  kind="security_alert"),
        ])
        assert outcome == {"imported": 6, "duplicates": 0, "rejected": []}, outcome
        store.create_incident(
            incident_id="INC-1", exercise_id="EX-TEST-001",
            instance_id="PTI-01", alert_id="ALERT-INCIDENT",
            summary="Synthetic incident", synthetic=True,
        )
        store.close()
        platform = Platform(self.db)
        platform.create_user("admin", "synthetic-admin-password", "admin")
        platform.audit("admin", "test", "retention", "ok")
        platform.set_alert_status("ALERT-OLD-1", "acknowledged", "admin")
        platform.close()

    def tearDown(self):
        self.tmp.cleanup()

    def event_ids(self):
        db = sqlite3.connect(self.db)
        try:
            return {row[0] for row in db.execute("SELECT event_id FROM events")}
        finally:
            db.close()


class PolicyTests(RetentionCase):
    def test_defaults_never_delete_evidence_audit_incidents(self):
        self.assertIsNone(DEFAULT_POLICY["evidence"])
        self.assertIsNone(DEFAULT_POLICY["audit"])
        self.assertIsNone(DEFAULT_POLICY["incidents"])
        for kind in ("evidence", "audit", "incidents"):
            with self.assertRaises(ValueError):
                validate_policy({kind: 30})

    def test_policy_validation(self):
        merged = validate_policy({"endpoint_event": 30})
        self.assertEqual(merged["endpoint_event"], 30)
        self.assertEqual(merged["security_alert"],
                         DEFAULT_POLICY["security_alert"])
        self.assertIsNone(validate_policy({"endpoint_event": None})
                          ["endpoint_event"])
        for bad in ({"nope": 1}, {"endpoint_event": 0},
                    {"endpoint_event": -5}, {"endpoint_event": True},
                    {"endpoint_event": "30"}, "not-a-dict"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                validate_policy(bad)


class StorageStatsTests(RetentionCase):
    def test_stats_shape_and_counts(self):
        stats = storage_stats(self.db)
        self.assertGreater(stats["db_bytes"], 0)
        self.assertEqual(stats["tables"]["events"], 6)
        self.assertEqual(stats["tables"]["incidents"], 1)
        self.assertEqual(stats["tables"]["platform_users"], 1)
        self.assertGreater(stats["disk_free_bytes"], 0)
        self.assertIn(stats["level"], ("ok", "warn", "critical"))

    def test_thresholds_warn_and_critical(self):
        warn = storage_stats(self.db, {"db_warn_bytes": 1,
                                       "db_critical_bytes": 10 ** 12})
        self.assertEqual(warn["level"], "warn")
        self.assertTrue(warn["reasons"])
        critical = storage_stats(self.db, {"db_critical_bytes": 1})
        self.assertEqual(critical["level"], "critical")
        disk = storage_stats(
            self.db,
            {"disk_free_warn_percent": 101.0,
             "disk_free_critical_percent": 100.5},
        )
        self.assertEqual(disk["level"], "critical")
        with self.assertRaises(ValueError):
            storage_stats(self.db, {"unknown_threshold": 1})
        with self.assertRaises(ValueError):
            storage_stats(self.root / "missing.db")


class ArchiveTests(RetentionCase):
    def test_dry_run_is_default_and_touches_nothing(self):
        before = self.event_ids()
        report = archive_old_events(self.db, now=NOW)
        self.assertTrue(report["dry_run"])
        self.assertEqual(report["candidates"], 3)
        self.assertEqual(report["by_kind"],
                         {"endpoint_event": 1, "network_event": 1,
                          "security_alert": 1})
        self.assertEqual(report["protected_by_incident"], 1)
        self.assertEqual(report["deleted"], 0)
        self.assertIsNone(report["archive"])
        self.assertEqual(self.event_ids(), before)
        self.assertFalse(self.archive_dir.exists())

    def test_archive_then_delete_only_verified_rows(self):
        report = archive_old_events(
            self.db, archive_dir=self.archive_dir,
            dry_run=False, now=NOW,
        )
        self.assertEqual(report["archived"], 3)
        self.assertEqual(report["deleted"], 3)
        self.assertEqual(report["alert_status_rows_deleted"], 1)
        self.assertEqual(
            self.event_ids(), {"EVT-NEW-1", "ALERT-KEPT", "ALERT-INCIDENT"}
        )
        archive = Path(report["archive"])
        manifest = json.loads(Path(report["manifest"]).read_text())
        self.assertEqual(manifest["total"], 3)
        self.assertEqual(
            manifest["sha256"],
            hashlib.sha256(archive.read_bytes()).hexdigest(),
        )
        self.assertEqual(manifest["time_range"]["earliest"],
                         "2025-01-01T10:00:00+00:00")
        with gzip.open(archive, "rt", encoding="utf-8") as handle:
            lines = [json.loads(line) for line in handle]
        self.assertEqual(
            {line["record"].get("event_id") or line["record"].get("alert_id")
             for line in lines},
            {"EVT-OLD-1", "EVT-OLD-2", "ALERT-OLD-1"},
        )
        check = verify_archive(archive)
        self.assertTrue(check["ok"], check["errors"])
        # Incidents, audit and users are untouched by archival.
        db = sqlite3.connect(self.db)
        try:
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0], 1)
            self.assertGreaterEqual(
                db.execute("SELECT COUNT(*) FROM platform_audit")
                .fetchone()[0], 1)
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM platform_users")
                .fetchone()[0], 1)
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM platform_alert_status")
                .fetchone()[0], 0)
        finally:
            db.close()
        # A second run finds nothing left to archive.
        again = archive_old_events(
            self.db, archive_dir=self.archive_dir, dry_run=False, now=NOW)
        self.assertEqual(again["candidates"], 0)
        self.assertIsNone(again["archive"])

    def test_tampered_archive_fails_verification(self):
        report = archive_old_events(
            self.db, archive_dir=self.archive_dir, dry_run=False, now=NOW)
        archive = Path(report["archive"])
        data = bytearray(archive.read_bytes())
        data[-5] ^= 0xFF
        archive.write_bytes(bytes(data))
        check = verify_archive(archive)
        self.assertFalse(check["ok"])
        self.assertTrue(check["errors"])

    def test_delete_refused_without_archive_dir(self):
        with self.assertRaises(ValueError):
            archive_old_events(self.db, dry_run=False, now=NOW)
        self.assertEqual(len(self.event_ids()), 6)

    def test_keep_forever_policy_archives_nothing(self):
        policy = {kind: None for kind in
                  ("endpoint_event", "network_event", "security_alert")}
        report = archive_old_events(
            self.db, policy, self.archive_dir, dry_run=False, now=NOW)
        self.assertEqual(report["candidates"], 0)
        self.assertEqual(len(self.event_ids()), 6)

    def test_unparseable_timestamp_is_never_deleted(self):
        db = sqlite3.connect(self.db)
        with db:
            db.execute(
                "UPDATE events SET timestamp = 'not-a-time' "
                "WHERE event_id = 'EVT-OLD-1'")
        db.close()
        report = archive_old_events(
            self.db, archive_dir=self.archive_dir, dry_run=False, now=NOW)
        self.assertEqual(report["unparseable_timestamp"], 1)
        self.assertIn("EVT-OLD-1", self.event_ids())


class BackupRestoreTests(RetentionCase):
    def test_create_verify_and_manifest(self):
        dest = self.root / "backups" / "soc-2027.db"
        manifest = create_backup(self.db, dest)
        self.assertTrue(dest.is_file())
        self.assertEqual(manifest["tables"]["events"], 6)
        self.assertEqual(manifest["tables"]["platform_users"], 1)
        self.assertEqual(
            manifest["sha256"],
            hashlib.sha256(dest.read_bytes()).hexdigest(),
        )
        self.assertIn("app_version", manifest)
        self.assertIn("user_version", manifest)
        check = verify_backup(dest, require_manifest=True)
        self.assertTrue(check["ok"], check["errors"])
        self.assertEqual(check["tables"], manifest["tables"])
        # Refuses to clobber without overwrite=True.
        with self.assertRaises(ValueError):
            create_backup(self.db, dest)
        create_backup(self.db, dest, overwrite=True)
        with self.assertRaises(ValueError):
            create_backup(self.db, self.db)
        with self.assertRaises(ValueError):
            create_backup(self.root / "missing.db", self.root / "x.db")

    def test_wal_database_backup_is_complete(self):
        db = sqlite3.connect(self.db)
        db.execute("PRAGMA journal_mode = WAL")
        with db:
            db.execute(
                "INSERT INTO platform_settings (key, value_json) "
                "VALUES ('wal_probe', '\"yes\"')")
        # Leave the WAL un-checkpointed and the connection open.
        dest = self.root / "wal-backup.db"
        create_backup(self.db, dest)
        db.close()
        check = verify_backup(dest, require_manifest=True)
        self.assertTrue(check["ok"], check["errors"])
        restored = sqlite3.connect(dest)
        try:
            self.assertEqual(
                restored.execute(
                    "SELECT value_json FROM platform_settings "
                    "WHERE key = 'wal_probe'").fetchone()[0],
                '"yes"',
            )
            self.assertEqual(
                restored.execute("PRAGMA journal_mode").fetchone()[0],
                "delete",
            )
        finally:
            restored.close()

    def test_corrupted_backup_is_rejected_and_dest_untouched(self):
        dest = self.root / "backup.db"
        create_backup(self.db, dest)
        data = bytearray(dest.read_bytes())
        # Corrupt page content well past the header.
        for index in range(len(data) // 2, len(data) // 2 + 64):
            data[index] ^= 0xFF
        dest.write_bytes(bytes(data))
        check = verify_backup(dest)
        self.assertFalse(check["ok"])
        self.assertTrue(check["errors"])
        target = self.root / "restored.db"
        target.write_bytes(b"sentinel")
        with self.assertRaises(ValueError):
            restore_backup(dest, target, overwrite=True)
        self.assertEqual(target.read_bytes(), b"sentinel")

    def test_garbage_and_truncated_backups_are_rejected(self):
        garbage = self.root / "garbage.db"
        garbage.write_bytes(b"this is not sqlite at all" * 10)
        self.assertFalse(verify_backup(garbage)["ok"])
        with self.assertRaises(ValueError):
            restore_backup(garbage, self.root / "out.db")
        self.assertFalse((self.root / "out.db").exists())

        good = self.root / "good.db"
        create_backup(self.db, good)
        truncated = self.root / "truncated.db"
        truncated.write_bytes(good.read_bytes()[:512])
        self.assertFalse(verify_backup(truncated)["ok"])

    def test_manifest_mismatch_is_rejected(self):
        dest = self.root / "backup.db"
        create_backup(self.db, dest)
        # Swap in a different, internally-valid database: integrity
        # passes but the manifest hash/counts must catch it.
        other = self.root / "other.db"
        store = EventStore(other)
        store.insert_many([event("EVT-ONLY", "2026-12-01T10:00:00+00:00")])
        store.close()
        dest.write_bytes(other.read_bytes())
        check = verify_backup(dest)
        self.assertFalse(check["ok"])
        self.assertTrue(any("manifest" in e for e in check["errors"]))

    def test_restore_drill_seed_backup_delete_restore_compare(self):
        before_ids = self.event_ids()
        dest = self.root / "drill-backup.db"
        manifest = create_backup(self.db, dest)
        # Disaster: the live database and its sidecars are gone.
        for suffix in ("", "-wal", "-shm", "-journal"):
            Path(str(self.db) + suffix).unlink(missing_ok=True)
        self.assertFalse(self.db.exists())
        result = restore_backup(dest, self.db)
        self.assertTrue(result["ok"])
        self.assertEqual(result["tables"], manifest["tables"])
        self.assertEqual(self.event_ids(), before_ids)
        platform = Platform(self.db)
        try:
            self.assertIsNotNone(
                platform.authenticate("admin", "synthetic-admin-password"))
            self.assertTrue(platform.integrity_check()["ok"])
        finally:
            platform.close()
        store = EventStore(self.db)
        try:
            self.assertEqual(store.stats()["total_events"], 6)
            self.assertIsNotNone(store.get_incident("INC-1"))
        finally:
            store.close()

    def test_restore_refuses_existing_dest_without_overwrite(self):
        dest = self.root / "backup.db"
        create_backup(self.db, dest)
        with self.assertRaises(ValueError):
            restore_backup(dest, self.db)
        # With overwrite, stale WAL sidecars are removed.
        Path(str(self.db) + "-wal").write_bytes(b"stale")
        result = restore_backup(dest, self.db, overwrite=True)
        self.assertTrue(result["ok"])
        self.assertFalse(Path(str(self.db) + "-wal").exists())
        self.assertEqual(len(self.event_ids()), 6)



class OwnerOnlyAndThresholdTests(unittest.TestCase):
    @unittest.skipUnless(__import__("os").name == "posix", "POSIX modes")
    def test_backup_restore_and_archive_are_owner_only(self):
        import os
        import stat
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            db = folder / "soc.db"
            conn = sqlite3.connect(db)
            conn.execute(
                "CREATE TABLE events (event_id TEXT, kind TEXT, "
                "timestamp TEXT, record_json TEXT)")
            conn.execute(
                "INSERT INTO events VALUES ('e1', 'endpoint_event', "
                "'2020-01-01T00:00:00+00:00', '{\"event_id\": \"e1\"}')")
            conn.commit(); conn.close()
            result = create_backup(db, folder / "backup.db")
            for path in (folder / "backup.db", Path(result["manifest"])):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            restored = folder / "restored.db"
            restore_backup(folder / "backup.db", restored)
            self.assertEqual(stat.S_IMODE(restored.stat().st_mode), 0o600)
            report = archive_old_events(
                db, archive_dir=folder / "archives", dry_run=False,
                now=NOW)
            self.assertEqual(report["deleted"], 1)
            self.assertEqual(
                stat.S_IMODE(Path(report["archive"]).stat().st_mode), 0o600)

    def test_storage_thresholds_must_be_finite_and_in_range(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "soc.db"
            sqlite3.connect(db).close()
            for bad in ({"disk_free_warn_percent": float("nan")},
                        {"db_warn_bytes": -1},
                        {"disk_free_warn_percent": float("inf")}):
                with self.assertRaises(ValueError, msg=str(bad)):
                    storage_stats(db, bad)

if __name__ == "__main__":
    unittest.main()
