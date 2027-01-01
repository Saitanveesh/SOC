"""Forensics tests: metadata magic, integrity, timeline, report."""

import hashlib
import tempfile
import unittest
from pathlib import Path

try:
    import helpers  # noqa: F401  (sets up sys.path)
except ModuleNotFoundError:  # run as tests.test_* from the repo root
    from tests import helpers  # noqa: F401
from soc.forensics import (
    build_timeline,
    file_metadata,
    investigation_report,
    report_markdown,
    verify_evidence_integrity,
)
from soc.platform import Platform
from soc.storage import EventStore

CONTENT = b"synthetic evidence content for training\n"


def event(event_id, timestamp, **overrides):
    record = {
        "kind": "endpoint_event",
        "event_id": event_id,
        "exercise_id": "EX-TEST-001",
        "instance_id": "PTI-01",
        "timestamp": timestamp,
        "role": "victim",
        "event_type": "process_create",
        "summary": "Synthetic process activity on victim role",
        "severity": "medium",
        "source": "sysmon",
        "synthetic": True,
    }
    record.update(overrides)
    return record


def alert(alert_id, timestamp, **overrides):
    record = {
        "kind": "security_alert",
        "alert_id": alert_id,
        "exercise_id": "EX-TEST-001",
        "instance_id": "PTI-01",
        "timestamp": timestamp,
        "title": "Synthetic high severity finding | check this",
        "severity": "critical",
        "evidence_event_ids": ["EVT-1"],
        "status": "open",
        "source": "manual",
        "synthetic": True,
    }
    record.update(overrides)
    return record


class ForensicsTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db_path = self.root / "soc.db"
        self.store = EventStore(self.db_path)
        self.platform = Platform(self.db_path)

    def tearDown(self):
        self.platform.close()
        self.store.close()
        self.tmp.cleanup()

    def register(self, content=CONTENT, evidence_id="EVD-TEST-001"):
        return self.platform.register_evidence(
            {
                "evidence_id": evidence_id,
                "instance_id": "PTI-01",
                "exercise_id": "EX-TEST-001",
                "name": "synthetic-notes.txt",
                "sha256": hashlib.sha256(content).hexdigest(),
                "size_bytes": len(content),
                "registered_by": "blue_team",
                "synthetic": True,
            }
        )


class FileMetadataTests(ForensicsTestCase):
    def write(self, name, content):
        path = self.root / name
        path.write_bytes(content)
        return path

    def test_metadata_hashes_size_extension_times(self):
        path = self.write("notes.TXT", CONTENT)
        metadata = file_metadata(path)
        self.assertEqual(metadata["name"], "notes.TXT")
        self.assertEqual(metadata["extension"], ".txt")
        self.assertEqual(metadata["size"], len(CONTENT))
        self.assertEqual(metadata["size_bytes"], len(CONTENT))
        self.assertEqual(
            metadata["sha256"], hashlib.sha256(CONTENT).hexdigest()
        )
        self.assertEqual(metadata["md5"], hashlib.md5(CONTENT).hexdigest())
        self.assertEqual(metadata["type_guess"], "text")
        self.assertTrue(metadata["created_at"])
        self.assertTrue(metadata["modified_at"])

    def test_magic_type_guesses(self):
        cases = [
            ("a.bin", b"MZ\x90\x00synthetic", "PE"),
            ("b.bin", b"\x7fELF\x02\x01synthetic", "ELF"),
            ("c.bin", b"%PDF-1.7 synthetic", "PDF"),
            ("d.bin", b"\x89PNG\r\n\x1a\nsynthetic", "PNG"),
            ("e.bin", b"\xff\xd8\xff\xe0synthetic", "JPEG"),
            ("f.bin", b"PK\x03\x04synthetic", "ZIP"),
            ("g.bin", b"plain synthetic text\n", "text"),
            ("h.bin", bytes(range(256)), "unknown"),
            ("i.bin", b"", "unknown"),
        ]
        for name, content, expected in cases:
            metadata = file_metadata(self.write(name, content))
            self.assertEqual(metadata["type_guess"], expected, name)
            self.assertEqual(metadata["file_type"], expected, name)

    def test_missing_and_directory_raise_plain_errors(self):
        with self.assertRaises(ValueError):
            file_metadata(self.root / "missing.bin")
        with self.assertRaises(ValueError):
            file_metadata(self.root)


class IntegrityTests(ForensicsTestCase):
    def test_verified_by_content_and_path(self):
        self.register()
        by_content = verify_evidence_integrity(
            self.platform, "EVD-TEST-001", content=CONTENT
        )
        self.assertEqual(by_content["status"], "verified")
        self.assertEqual(by_content["actual_sha256"], by_content["expected_sha256"])
        path = self.root / "synthetic-notes.txt"
        path.write_bytes(CONTENT)
        by_path = verify_evidence_integrity(
            self.platform, "EVD-TEST-001", path=path
        )
        self.assertEqual(by_path["status"], "verified")
        self.assertTrue(by_path["custody"]["sequence_ok"])
        self.assertTrue(by_path["custody"]["chronological"])
        self.assertEqual(by_path["custody"]["gaps"], [])

    def test_mismatch_and_missing_statuses(self):
        self.register()
        mismatch = verify_evidence_integrity(
            self.platform, "EVD-TEST-001", content=b"changed synthetic content"
        )
        self.assertEqual(mismatch["status"], "mismatch")
        self.assertNotEqual(
            mismatch["actual_sha256"], mismatch["expected_sha256"]
        )
        missing_file = verify_evidence_integrity(
            self.platform, "EVD-TEST-001", path=self.root / "gone.txt"
        )
        self.assertEqual(missing_file["status"], "missing")
        no_content = verify_evidence_integrity(self.platform, "EVD-TEST-001")
        self.assertEqual(no_content["status"], "missing")
        unknown = verify_evidence_integrity(
            self.platform, "EVD-NOPE", content=CONTENT
        )
        self.assertEqual(unknown["status"], "missing")
        self.assertFalse(unknown["custody"]["sequence_ok"])

    def test_bad_arguments_and_read_only(self):
        self.register()
        before = len(self.platform.evidence_custody("EVD-TEST-001"))
        verify_evidence_integrity(self.platform, "EVD-TEST-001", content=CONTENT)
        after = len(self.platform.evidence_custody("EVD-TEST-001"))
        self.assertEqual(before, after)
        with self.assertRaises(ValueError):
            verify_evidence_integrity(
                self.platform,
                "EVD-TEST-001",
                path=self.root / "x.txt",
                content=CONTENT,
            )
        with self.assertRaises(ValueError):
            verify_evidence_integrity(
                self.platform, "EVD-TEST-001", content="text not bytes"
            )

    def test_custody_sequence_after_platform_verify(self):
        self.register()
        self.assertTrue(
            self.platform.verify_evidence("EVD-TEST-001", CONTENT, actor="blue_team")
        )
        result = verify_evidence_integrity(
            self.platform, "EVD-TEST-001", content=CONTENT
        )
        self.assertEqual(result["custody"]["count"], 2)
        self.assertTrue(result["custody"]["sequence_ok"])


class TimelineTests(ForensicsTestCase):
    def test_gap_detection_over_30_minutes(self):
        self.store.insert_many(
            [
                event("EVT-1", "2026-01-01T10:00:00+00:00"),
                event("EVT-2", "2026-01-01T10:30:00+00:00"),
                event("EVT-3", "2026-01-01T11:31:00+00:00"),
            ]
        )
        timeline = build_timeline(
            self.store,
            instance_id="PTI-01",
            exercise_id="EX-TEST-001",
        )
        self.assertEqual(len(timeline["gaps"]), 1)
        self.assertEqual(timeline["gaps"][0]["after_id"], "EVT-2")
        self.assertEqual(timeline["gaps"][0]["before_id"], "EVT-3")
        self.assertEqual(timeline["gaps"][0]["minutes"], 61.0)
        types = [entry["type"] for entry in timeline["entries"]]
        self.assertEqual(types, ["event", "event", "gap", "event"])
        with self.assertRaises(ValueError):
            build_timeline(self.store, gap_minutes=0)

    def test_merged_timeline_types_and_order(self):
        self.store.insert_many(
            [
                event("EVT-1", "2026-01-01T10:00:00+00:00"),
                alert("ALERT-1", "2026-01-01T10:05:00+00:00"),
            ]
        )
        self.store.create_incident(
            incident_id="INC-TEST-001",
            exercise_id="EX-TEST-001",
            instance_id="PTI-01",
            alert_id="ALERT-1",
            summary="Synthetic incident for training",
            synthetic=True,
        )
        self.register()
        self.platform.audit(
            "blue_team", "review", "EX-TEST-001", "success", "synthetic review"
        )
        self.platform.audit(
            "blue_team", "review", "EX-OTHER", "success", "unrelated"
        )
        timeline = build_timeline(
            self.store,
            self.platform,
            instance_id="PTI-01",
            exercise_id="EX-TEST-001",
        )
        types = {entry["type"] for entry in timeline["entries"]}
        self.assertTrue(
            {"event", "alert", "incident", "evidence", "custody", "audit"}
            <= types
        )
        audit_titles = [
            e["title"] for e in timeline["entries"] if e["type"] == "audit"
        ]
        self.assertEqual(len(audit_titles), 1)
        self.assertIn("EX-TEST-001", audit_titles[0])
        stamps = [
            e["timestamp"] for e in timeline["entries"] if e["timestamp"]
        ]
        self.assertEqual(stamps, sorted(stamps))


class ReportTests(ForensicsTestCase):
    def setUp(self):
        super().setUp()
        self.store.insert_many(
            [
                event("EVT-1", "2026-01-01T10:00:00+00:00"),
                alert("ALERT-1", "2026-01-01T10:05:00+00:00"),
                event(
                    "EVT-2",
                    "2026-01-01T12:00:00+00:00",
                    severity="high",
                    summary="Synthetic high severity process marker",
                ),
            ]
        )
        self.register()

    def test_investigation_report_counts_findings_integrity(self):
        report = investigation_report(
            self.store,
            self.platform,
            instance_id="PTI-01",
            exercise_id="EX-TEST-001",
            title="Synthetic investigation",
        )
        self.assertEqual(report["title"], "Synthetic investigation")
        self.assertEqual(report["summary"]["total_events"], 3)
        self.assertEqual(report["summary"]["by_severity"]["critical"], 1)
        self.assertEqual(report["summary"]["evidence_items"], 1)
        self.assertGreaterEqual(report["summary"]["timeline_gaps"], 1)
        self.assertEqual(
            [f["severity"] for f in report["findings"]],
            ["critical", "high"],
        )
        self.assertEqual(len(report["evidence_integrity"]), 1)
        self.assertEqual(
            report["evidence_integrity"][0]["status"], "missing"
        )
        self.assertTrue(report["actions"])
        with self.assertRaises(ValueError):
            investigation_report(self.store, title="")

    def test_report_markdown_tables_and_escaping(self):
        report = investigation_report(
            self.store,
            self.platform,
            instance_id="PTI-01",
            exercise_id="EX-TEST-001",
            title="Synthetic investigation",
        )
        markdown = report_markdown(report)
        for fragment in [
            "# Synthetic investigation",
            "## Summary",
            "## Findings (highest severity first)",
            "## Timeline",
            "## Evidence integrity",
            "## Actions",
            "EVD-TEST-001",
            "ALERT-1",
            "\\| check this",
        ]:
            self.assertIn(fragment, markdown)
        with self.assertRaises(ValueError):
            report_markdown({"nope": True})


if __name__ == "__main__":
    unittest.main()
