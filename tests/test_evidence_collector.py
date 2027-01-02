"""Independent evidence collector tests.

All records are fictional. The properties under test are the ones
that keep collection independent and honest: originals are stored
byte for byte and cannot be changed through any API or direct SQL,
the hash chain detects tampering, reference observations refuse
every non-evaluation purpose (and log the refusal), analytical
modules do not import the collector, and overhead figures are
present or explicitly unavailable -- never invented zeros.
"""

import ast
import dataclasses
import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (path setup)
from soc.evidence_collector import (
    GENESIS_HASH,
    AccessRefusedError,
    EvidenceCollector,
    EvidenceCollectorError,
)

ROOT = Path(__file__).resolve().parents[1]
ANALYTICAL_MODULES = (
    "detection.py",
    "correlation.py",
    "adaptive.py",
    "adaptive_intelligence.py",
)


def filled_collector(path=":memory:"):
    collector = EvidenceCollector(
        path, collector_id="collector-test-1")
    collector.append(b"first fictional record\n",
                     source="endpoint_role",
                     received_at="2027-01-02T10:00:00+00:00")
    collector.append("second fictional record\r\n",
                     source="network_role",
                     received_at="2027-01-02T10:00:01+00:00")
    collector.append(b"\x00\xff third \x00",
                     source="endpoint_role",
                     received_at="2027-01-02T10:00:02+00:00")
    return collector


class RawPreservationTests(unittest.TestCase):
    def setUp(self):
        self.collector = EvidenceCollector(
            collector_id="collector-test-1")

    def tearDown(self):
        self.collector.close()

    def test_binary_raw_preserved_byte_exact(self):
        raw = bytes(range(256)) + b"\r\n  trailing spaces  \x00\xff"
        record = self.collector.append(raw, source="endpoint_role")
        self.assertEqual(record.raw, raw)
        self.assertEqual(record.raw_kind, "bytes")
        self.assertIsNone(record.text)
        self.assertEqual(record.byte_count, len(raw))
        self.assertEqual(record.content_hash,
                         hashlib.sha256(raw).hexdigest())
        self.assertEqual(self.collector.get(record.sequence).raw, raw)
        self.assertEqual(self.collector.get(record.record_id).raw, raw)

    def test_text_preserved_exactly_no_normalisation(self):
        text = "line one\r\nline two\n  indented  \t\nunicode: caf\u00e9 \u2603"
        record = self.collector.append(text, source="network_role")
        self.assertEqual(record.raw_kind, "text")
        self.assertEqual(record.raw, text.encode("utf-8"))
        self.assertEqual(record.text, text)
        self.assertEqual(self.collector.get(1).text, text)

    def test_empty_record_and_metadata_stamped(self):
        record = self.collector.append(
            b"", source="endpoint_role",
            received_at="2027-01-02T10:00:00Z")
        self.assertEqual(record.raw, b"")
        self.assertEqual(record.sequence, 1)
        self.assertEqual(record.source, "endpoint_role")
        self.assertEqual(record.collector_id, "collector-test-1")
        self.assertEqual(record.received_at,
                         "2027-01-02T10:00:00+00:00")
        self.assertEqual(record.prev_hash, GENESIS_HASH)

    def test_sequence_and_chain_linkage(self):
        collector = filled_collector()
        try:
            records = collector.list_records()
            self.assertEqual([r.sequence for r in records], [1, 2, 3])
            self.assertEqual(records[0].prev_hash, GENESIS_HASH)
            self.assertEqual(records[1].prev_hash,
                             records[0].entry_hash)
            self.assertEqual(records[2].prev_hash,
                             records[1].entry_hash)
            self.assertEqual(collector.head_hash(),
                             records[2].entry_hash)
            self.assertEqual(collector.count(), 3)
            result = collector.verify_chain()
            self.assertTrue(result["valid"], result)
            self.assertEqual(result["checked"], 3)
            self.assertIsNone(result["first_bad_sequence"])
        finally:
            collector.close()

    def test_invalid_inputs_refused(self):
        for raw in (42, None, ["x"], {"x": 1}):
            with self.subTest(raw=raw):
                with self.assertRaises(EvidenceCollectorError):
                    self.collector.append(raw, source="endpoint_role")
        for source in ("", "  ", None, 42):
            with self.subTest(source=source):
                with self.assertRaises(EvidenceCollectorError):
                    self.collector.append(b"x", source=source)
        with self.assertRaises(EvidenceCollectorError):
            self.collector.append(b"x", source="endpoint_role",
                                  received_at="not-a-time")
        with self.assertRaises(EvidenceCollectorError):
            EvidenceCollector(collector_id="")
        with self.assertRaises(EvidenceCollectorError):
            EvidenceCollector(data_kind="guessed")

    def test_duplicate_record_id_never_overwrites(self):
        self.collector.append(b"original", source="endpoint_role",
                              record_id="rec-1")
        with self.assertRaises(EvidenceCollectorError):
            self.collector.append(b"replacement",
                                  source="endpoint_role",
                                  record_id="rec-1")
        self.assertEqual(self.collector.get("rec-1").raw, b"original")
        self.assertEqual(self.collector.count(), 1)


class ImmutabilityTests(unittest.TestCase):
    def test_returned_records_are_frozen_copies(self):
        collector = filled_collector()
        try:
            record = collector.get(1)
            with self.assertRaises(dataclasses.FrozenInstanceError):
                record.raw = b"changed"
            with self.assertRaises(dataclasses.FrozenInstanceError):
                record.source = "changed"
            as_dict = record.to_dict()
            as_dict["raw"] = b"changed"
            as_dict["source"] = "changed"
            again = collector.get(1)
            self.assertEqual(again.raw, b"first fictional record\n")
            self.assertEqual(again.source, "endpoint_role")
            copies = collector.analytical_copies()
            self.assertIsInstance(copies, tuple)
            self.assertEqual(collector.analytical_copy(2).sequence, 2)
        finally:
            collector.close()

    def test_mutable_input_copied_on_append(self):
        collector = EvidenceCollector()
        try:
            raw = bytearray(b"mutable fictional bytes")
            record = collector.append(raw, source="endpoint_role")
            raw[:] = b"X" * len(raw)
            self.assertEqual(record.raw, b"mutable fictional bytes")
            self.assertEqual(collector.get(1).raw,
                             b"mutable fictional bytes")
        finally:
            collector.close()

    def test_no_update_or_delete_api(self):
        for name in ("update", "delete", "remove", "edit", "modify",
                     "replace", "set_record", "update_record",
                     "delete_record", "remove_record",
                     "update_reference", "delete_reference"):
            self.assertFalse(hasattr(EvidenceCollector, name), name)

    def test_direct_sql_update_and_delete_refused_by_triggers(self):
        with tempfile.TemporaryDirectory() as tmp:
            collector = filled_collector(tmp)
            collector.append_reference(b"reference fictional",
                                       source="independent_observer")
            evidence_path = collector.evidence_db_path
            reference_path = collector.reference_db_path
            collector.close()
            for path, table in ((evidence_path, "ec_records"),
                                (reference_path, "ref_observations")):
                conn = sqlite3.connect(str(path))
                try:
                    with self.assertRaises(sqlite3.IntegrityError):
                        with conn:
                            conn.execute(
                                f"UPDATE {table} SET raw = ?"
                                " WHERE sequence = 1", (b"changed",))
                    with self.assertRaises(sqlite3.IntegrityError):
                        with conn:
                            conn.execute(
                                f"DELETE FROM {table}"
                                " WHERE sequence = 1")
                finally:
                    conn.close()

    def test_replace_into_refused_for_records_reference_and_log(self):
        # QA defect D2: REPLACE INTO used to rewrite a stored
        # original without firing the update/delete triggers.
        with tempfile.TemporaryDirectory() as tmp:
            collector = EvidenceCollector(tmp)
            record = collector.append(
                b"original", source="monitor", record_id="r1")
            collector.append(b"second", source="monitor",
                             record_id="r2")
            collector.append_reference(
                b"ground truth", source="instructor",
                record_id="ref-1")
            forged = (1, "r1", "monitor", record.collector_id,
                      record.received_at, b"TAMPERED", "bytes", 8,
                      record.content_hash, record.prev_hash,
                      record.entry_hash)
            attempts = [
                (collector.evidence_db_path,
                 "REPLACE INTO ec_records VALUES"
                 " (?,?,?,?,?,?,?,?,?,?,?)", forged),
                (collector.evidence_db_path,
                 "INSERT OR REPLACE INTO ec_records VALUES"
                 " (?,?,?,?,?,?,?,?,?,?,?)",
                 (9,) + forged[1:]),
                (collector.reference_db_path,
                 "REPLACE INTO ref_observations VALUES"
                 " (?,?,?,?,?,?,?,?,?,?,?)",
                 (1, "ref-1") + forged[2:]),
                (collector.reference_db_path,
                 "REPLACE INTO ref_access_log VALUES"
                 " (?,?,?,?,?,?,?,?)",
                 (1, record.received_at, "forger", "evaluation",
                  "get_reference", "ref-1", 1, "forged")),
            ]
            for path, sql, params in attempts:
                conn = sqlite3.connect(str(path))
                try:
                    with self.assertRaises(sqlite3.Error, msg=sql):
                        conn.execute(sql, params)
                        conn.commit()
                finally:
                    conn.close()
            self.assertEqual(collector.get(1).raw, b"original")
            self.assertTrue(collector.verify_chain()["valid"])
            collector.close()


class SeparateStoreTests(unittest.TestCase):
    def test_own_files_distinct_from_framework_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            collector = filled_collector(tmp)
            try:
                self.assertEqual(collector.evidence_db_path.name,
                                 "evidence_collector.sqlite3")
                self.assertEqual(collector.reference_db_path.name,
                                 "reference_observations.sqlite3")
                self.assertNotEqual(collector.evidence_db_path,
                                    collector.reference_db_path)
                self.assertTrue(collector.evidence_db_path.exists())
                collector.append_reference(
                    b"reference fictional",
                    source="independent_observer")
                self.assertTrue(collector.reference_db_path.exists())
                # Reference rows never appear in the evidence store.
                self.assertEqual(collector.count(), 3)
            finally:
                collector.close()

    def test_existing_file_path_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            framework_like = Path(tmp) / "soc.sqlite3"
            framework_like.write_bytes(b"not ours")
            with self.assertRaises(EvidenceCollectorError):
                EvidenceCollector(framework_like)
            self.assertEqual(framework_like.read_bytes(), b"not ours")

    def test_reopen_continues_sequence_and_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            collector = filled_collector(tmp)
            head = collector.head_hash()
            collector.close()
            reopened = EvidenceCollector(
                tmp, collector_id="collector-test-1")
            try:
                self.assertEqual(reopened.count(), 3)
                self.assertTrue(reopened.verify_chain()["valid"])
                record = reopened.append(b"fourth fictional",
                                         source="endpoint_role")
                self.assertEqual(record.sequence, 4)
                self.assertEqual(record.prev_hash, head)
                self.assertTrue(reopened.verify_chain()["valid"])
            finally:
                reopened.close()


class TamperDetectionTests(unittest.TestCase):
    """Simulate a party with file access who drops the triggers."""

    def _tampered(self, tmp, statements):
        collector = filled_collector(tmp)
        path = collector.evidence_db_path
        collector.close()
        conn = sqlite3.connect(str(path))
        try:
            with conn:
                for statement, params in statements:
                    conn.execute(statement, params)
        finally:
            conn.close()
        return EvidenceCollector(tmp, collector_id="collector-test-1")

    def test_altered_raw_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            collector = self._tampered(tmp, [
                ("DROP TRIGGER ec_records_no_update", ()),
                ("UPDATE ec_records SET raw = ? WHERE sequence = 2",
                 (b"altered fictional recor\r\n",)),
            ])
            try:
                result = collector.verify_chain()
                self.assertFalse(result["valid"])
                self.assertEqual(result["first_bad_sequence"], 2)
                self.assertIn("content_hash", result["detail"])
            finally:
                collector.close()

    def test_altered_metadata_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            collector = self._tampered(tmp, [
                ("DROP TRIGGER ec_records_no_update", ()),
                ("UPDATE ec_records SET source = ? WHERE sequence = 1",
                 ("someone_else",)),
            ])
            try:
                result = collector.verify_chain()
                self.assertFalse(result["valid"])
                self.assertEqual(result["first_bad_sequence"], 1)
            finally:
                collector.close()

    def test_removed_record_detected_as_gap(self):
        with tempfile.TemporaryDirectory() as tmp:
            collector = self._tampered(tmp, [
                ("DROP TRIGGER ec_records_no_delete", ()),
                ("DELETE FROM ec_records WHERE sequence = 2", ()),
            ])
            try:
                result = collector.verify_chain()
                self.assertFalse(result["valid"])
                self.assertEqual(result["expected_sequence"], 2)
                self.assertIn("gap", result["detail"])
            finally:
                collector.close()

    def test_empty_chain_verifies(self):
        collector = EvidenceCollector()
        try:
            result = collector.verify_chain()
            self.assertTrue(result["valid"])
            self.assertEqual(result["checked"], 0)
            self.assertEqual(result["head_hash"], GENESIS_HASH)
        finally:
            collector.close()


class ReferenceGateTests(unittest.TestCase):
    def setUp(self):
        self.collector = EvidenceCollector(
            collector_id="collector-test-1")
        self.meta = self.collector.append_reference(
            b"reference fictional observation",
            source="independent_observer",
            received_at="2027-01-02T10:00:00+00:00",
            actor="fictional.instructor")

    def tearDown(self):
        self.collector.close()

    def test_append_returns_metadata_only(self):
        self.assertNotIn("raw", self.meta)
        self.assertNotIn("text", self.meta)
        self.assertTrue(self.meta["evaluation_only"])
        self.assertFalse(self.meta["usable_for_detection"])

    def test_non_evaluation_purposes_refused_and_logged(self):
        for purpose in ("detection", "analysis", "correlation",
                        "adaptive", "", "  ", None, 42):
            with self.subTest(purpose=purpose):
                with self.assertRaises(AccessRefusedError):
                    self.collector.get_reference(
                        self.meta["record_id"], purpose=purpose,
                        actor="fictional.analyst")
                with self.assertRaises(AccessRefusedError):
                    self.collector.list_reference(
                        purpose=purpose, actor="fictional.analyst")
                with self.assertRaises(AccessRefusedError):
                    self.collector.reference_access_log(
                        purpose=purpose, actor="fictional.analyst")
                with self.assertRaises(AccessRefusedError):
                    self.collector.verify_reference_chain(
                        purpose=purpose, actor="fictional.analyst")
        log = self.collector.reference_access_log(
            purpose="evaluation", actor="fictional.instructor")
        refused = [e for e in log if not e["allowed"]]
        self.assertEqual(len(refused), 8 * 4)
        self.assertTrue(all(e["actor"] == "fictional.analyst"
                            for e in refused))

    def test_purpose_argument_is_required(self):
        with self.assertRaises(TypeError):
            self.collector.get_reference(self.meta["record_id"])
        with self.assertRaises(TypeError):
            self.collector.list_reference()

    def test_evaluation_read_flagged_and_logged(self):
        record = self.collector.get_reference(
            self.meta["record_id"], purpose="evaluation",
            actor="fictional.instructor")
        self.assertEqual(record.raw,
                         b"reference fictional observation")
        self.assertTrue(record.evaluation_only)
        self.assertFalse(record.usable_for_detection)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            record.raw = b"changed"
        listed = self.collector.list_reference(
            purpose="evaluation", actor="fictional.instructor")
        self.assertEqual(len(listed), 1)
        self.assertTrue(self.collector.verify_reference_chain(
            purpose="evaluation",
            actor="fictional.instructor")["valid"])
        log = self.collector.reference_access_log(
            purpose="evaluation", actor="fictional.instructor")
        actions = [e["action"] for e in log if e["allowed"]]
        self.assertIn("append_reference", actions)
        self.assertIn("get_reference", actions)
        self.assertIn("list_reference", actions)

    def test_reference_not_visible_through_evidence_reads(self):
        self.assertEqual(self.collector.count(), 0)
        self.assertEqual(self.collector.list_records(), ())
        with self.assertRaises(EvidenceCollectorError):
            self.collector.get(self.meta["record_id"])


class AnalyticalImportBoundaryTests(unittest.TestCase):
    def test_analytical_modules_do_not_import_collector(self):
        for name in ANALYTICAL_MODULES:
            path = ROOT / "src" / "soc" / name
            tree = ast.parse(path.read_text(encoding="utf-8"),
                             filename=str(path))
            imported = []
            names = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.extend(a.name for a in node.names)
                elif isinstance(node, ast.ImportFrom):
                    imported.append(node.module or "")
                    imported.extend(a.name for a in node.names)
                elif isinstance(node, ast.Name):
                    names.append(node.id)
                elif isinstance(node, ast.Attribute):
                    names.append(node.attr)
            with self.subTest(module=name):
                self.assertFalse(
                    any("evidence_collector" in item
                        for item in imported),
                    f"{name} imports the evidence collector: "
                    f"{imported}")
                for forbidden in ("ReferenceObservation",
                                  "append_reference", "get_reference",
                                  "list_reference",
                                  "verify_reference_chain",
                                  "reference_access_log"):
                    self.assertNotIn(forbidden, names,
                                     f"{name} references {forbidden}")


class OverheadTests(unittest.TestCase):
    def test_overhead_fields_present_after_appends(self):
        collector = filled_collector()
        try:
            collector.append_reference(
                b"reference fictional", source="independent_observer")
            # Reference counts are gated metadata: withheld without
            # an evaluation purpose, included with one.
            withheld = collector.overhead_summary()
            self.assertIsNone(withheld["reference_records"])
            self.assertIsNone(withheld["reference_total_bytes"])
            self.assertIsNone(
                withheld["reference_append_latency_seconds"])
            self.assertIn("withheld",
                          withheld["reference_counts_status"])
            summary = collector.overhead_summary(
                purpose="evaluation", actor="evaluator")
            self.assertEqual(summary["records"], 3)
            self.assertEqual(summary["reference_records"], 1)
            self.assertGreater(summary["total_bytes"], 0)
            self.assertIn("synthetic/development",
                          summary["measurement_label"])
            self.assertIn("not a lab", summary["measurement_label"])
            latency = summary["append_latency_seconds"]
            self.assertEqual(latency["status"], "ok")
            self.assertEqual(latency["count"], 3)
            for field in ("mean_seconds", "min_seconds",
                          "max_seconds", "p95_seconds"):
                self.assertIsNotNone(latency[field], field)
                self.assertGreaterEqual(latency[field], 0)
            self.assertLessEqual(latency["min_seconds"],
                                 latency["mean_seconds"])
            self.assertLessEqual(latency["mean_seconds"],
                                 latency["max_seconds"])
            throughput = summary["throughput"]
            self.assertEqual(throughput["status"], "ok")
            self.assertGreater(throughput["records_per_second"], 0)
            self.assertGreater(throughput["bytes_per_second"], 0)
            process = summary["process"]
            if process["status"] == "ok":
                self.assertIsNotNone(process["cpu_seconds"])
                self.assertIsNotNone(process["max_rss_bytes"])
                self.assertGreater(process["max_rss_bytes"], 0)
            else:
                self.assertEqual(process["status"], "unavailable")
                self.assertTrue(process["reason"])
                self.assertIsNone(process["cpu_seconds"])
                self.assertIsNone(process["max_rss_bytes"])
        finally:
            collector.close()

    def test_unmeasured_overhead_is_unavailable_not_zero(self):
        collector = EvidenceCollector()
        try:
            summary = collector.overhead_summary()
            self.assertEqual(summary["records"], 0)
            latency = summary["append_latency_seconds"]
            self.assertEqual(latency["status"], "unavailable")
            self.assertTrue(latency["reason"])
            self.assertIsNone(latency["mean_seconds"])
            throughput = summary["throughput"]
            self.assertEqual(throughput["status"], "unavailable")
            self.assertIsNone(throughput["records_per_second"])
            self.assertIsNone(throughput["bytes_per_second"])
        finally:
            collector.close()

    def test_reopened_store_latency_unavailable_counts_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            collector = filled_collector(tmp)
            collector.close()
            reopened = EvidenceCollector(tmp)
            try:
                summary = reopened.overhead_summary()
                self.assertEqual(summary["records"], 3)
                self.assertGreater(summary["total_bytes"], 0)
                self.assertEqual(
                    summary["append_latency_seconds"]["status"],
                    "unavailable")
            finally:
                reopened.close()


if __name__ == "__main__":
    unittest.main()
