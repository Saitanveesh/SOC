"""Integrity, relevance, failure-isolation and load tests.

Covers the properties that keep evidence honest under failure and
tampering: collector failures become explicit gaps while the
analytical layer continues, overhead under synthetic load is
measured in an isolated store and labelled synthetic, hash-chain
verification detects truncation against an externally recorded
head/count and never crashes on tampered row types, evidence is
relevant only when linked to the experiment through an asset inside
the time window (orphan/mismatched evidence is flagged), and
ground-truth metadata tampering is detected everywhere.

All records are fictional and synthetic; nothing here is a lab
measurement.
"""

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (path setup)
from soc.evidence_collector import (
    EvidenceCollector,
    EvidenceCollectorError,
    EvidenceRecord,
    _LatencyTracker,
)
from soc.evidence_model import (
    EvidenceGraph,
    relevance_report,
    sha256_text,
    verify_original,
)
from soc.ground_truth import (
    AccessRefusedError,
    GroundTruthError,
    GroundTruthStore,
)

TS = "2027-01-02T10:00:00+00:00"
WINDOW = {"window_start": "2027-01-02T09:00:00+00:00",
          "window_end": "2027-01-02T11:00:00+00:00"}


def link(source_id, target_id):
    return {"source_id": source_id, "target_id": target_id,
            "type": "leads_to", "source": "exercise record",
            "timestamp": TS, "basis": "recorded in the exercise log"}


def relevance_graph(evidence_fields=None, *, window=True):
    """experiment -> asset -> event -> evidence, inside the window."""
    graph = EvidenceGraph()
    graph.add_node({"id": "exp-1", "type": "experiment",
                    "timestamp": TS,
                    **(WINDOW if window else {})})
    graph.add_node({"id": "asset-1", "type": "asset", "timestamp": TS})
    graph.add_node({"id": "event-1", "type": "event", "timestamp": TS})
    fields = {"id": "ev-1", "type": "evidence", "timestamp": TS,
              "original_text": "fictional original log line"}
    fields.update(evidence_fields or {})
    graph.add_node(fields)
    graph.add_relationship(link("exp-1", "asset-1"))
    graph.add_relationship(link("asset-1", "event-1"))
    graph.add_relationship(link("event-1", "ev-1"))
    return graph


class FailureIsolationTests(unittest.TestCase):
    def test_isolated_success_runs_analytical_callback(self):
        collector = EvidenceCollector()
        try:
            seen = []
            outcome = collector.append_isolated(
                b"fictional record", source="endpoint_role",
                analytical_callback=lambda record, gap: seen.append(
                    (record.sequence, gap)) or "analysed")
            self.assertEqual(outcome["status"], "collected")
            self.assertFalse(outcome["evidence_missing"])
            self.assertEqual(outcome["analytical_result"], "analysed")
            self.assertEqual(seen, [(1, None)])
            self.assertEqual(collector.collection_gaps(), ())
        finally:
            collector.close()

    def test_collector_failure_gap_and_analysis_continues(self):
        collector = EvidenceCollector()
        try:
            collector.append(b"first", source="endpoint_role",
                             record_id="rec-1")
            seen = []
            outcome = collector.append_isolated(
                b"duplicate id record", source="endpoint_role",
                record_id="rec-1",
                analytical_callback=lambda record, gap: seen.append(
                    (record, gap["gap_id"])) or "continued")
            # Analysis ran despite the collector failure.
            self.assertEqual(outcome["status"], "gap")
            self.assertTrue(outcome["evidence_missing"])
            self.assertIsNone(outcome["record"])
            self.assertEqual(outcome["analytical_result"], "continued")
            self.assertEqual(seen[0][0], None)
            gap = outcome["gap"]
            self.assertTrue(gap["persisted"])
            self.assertEqual(gap["attempted_record_id"], "rec-1")
            self.assertEqual(gap["source"], "endpoint_role")
            self.assertEqual(gap["raw_byte_count"],
                             len(b"duplicate id record"))
            self.assertEqual(len(gap["raw_content_hash"]), 64)
            self.assertEqual(gap["last_known_sequence"], 1)
            self.assertEqual(collector.collection_gaps(), (gap,))
            # The next record collects normally; sequence stays
            # contiguous and the chain verifies.
            collector.append(b"second", source="endpoint_role")
            self.assertEqual(collector.count(), 2)
            self.assertTrue(collector.verify_chain()["valid"])
            summary = collector.overhead_summary()
            self.assertEqual(summary["collection_gaps"]["count"], 1)
            self.assertEqual(summary["collection_gaps"]
                             ["persisted_count"], 1)
            self.assertEqual(summary["failed_appends_this_process"], 1)
            self.assertEqual(
                summary["failed_append_latency_seconds"]["count"], 1)
        finally:
            collector.close()

    def test_direct_append_failure_raises_and_records_gap(self):
        collector = EvidenceCollector()
        try:
            with self.assertRaises(EvidenceCollectorError):
                collector.append(12345, source="endpoint_role")
            gaps = collector.collection_gaps()
            self.assertEqual(len(gaps), 1)
            self.assertIsNone(gaps[0]["raw_byte_count"])
            self.assertIsNone(gaps[0]["raw_content_hash"])
            self.assertEqual(collector.count(), 0)
        finally:
            collector.close()

    def test_analytical_failure_does_not_lose_evidence(self):
        collector = EvidenceCollector()
        try:
            def boom(record, gap):
                raise RuntimeError("fictional analysis failure")
            outcome = collector.append_isolated(
                b"kept", source="endpoint_role",
                analytical_callback=boom)
            self.assertEqual(outcome["status"], "collected")
            self.assertEqual(outcome["analytical_error"]["error_type"],
                             "RuntimeError")
            self.assertEqual(collector.count(), 1)
            self.assertTrue(collector.verify_chain()["valid"])
            with self.assertRaises(EvidenceCollectorError):
                collector.append_isolated(
                    b"x", source="s", analytical_callback="nope")
            self.assertEqual(collector.count(), 1)
        finally:
            collector.close()

    def test_closed_collector_gap_unpersisted_and_typed_errors(self):
        collector = EvidenceCollector()
        collector.append(b"before close", source="endpoint_role")
        collector.close()
        collector.close()  # idempotent
        seen = []
        outcome = collector.append_isolated(
            b"after close", source="endpoint_role",
            analytical_callback=lambda r, g: seen.append(g) or "ran")
        self.assertEqual(outcome["status"], "gap")
        self.assertFalse(outcome["gap"]["persisted"])
        self.assertIn("closed", outcome["gap"]["persistence_error"])
        self.assertEqual(outcome["analytical_result"], "ran")
        self.assertEqual(len(seen), 1)
        # Gaps remain readable after close; other ops fail typed.
        self.assertEqual(len(collector.collection_gaps()), 1)
        for call in (lambda: collector.append(b"x", source="s"),
                     lambda: collector.get(1),
                     lambda: collector.verify_chain(),
                     lambda: collector.overhead_summary(),
                     lambda: collector.count()):
            with self.assertRaises(EvidenceCollectorError):
                call()

    def test_gaps_persist_across_reopen_and_are_append_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            collector = EvidenceCollector(tmp)
            collector.append(b"one", source="s", record_id="r1")
            collector.append_isolated(b"dup", source="s",
                                      record_id="r1")
            collector.close()
            reopened = EvidenceCollector(tmp)
            try:
                gaps = reopened.collection_gaps()
                self.assertEqual(len(gaps), 1)
                self.assertTrue(gaps[0]["persisted"])
                summary = reopened.overhead_summary()
                self.assertEqual(
                    summary["collection_gaps"]["count"], 1)
                # Throughput after reopen covers this process only
                # and is available once it appends (not diluted by
                # the earlier process or idle time).
                reopened.append(b"two", source="s")
                throughput = reopened.overhead_summary()["throughput"]
                self.assertEqual(throughput["status"], "ok")
                self.assertGreater(throughput["bytes_per_second"], 0)
            finally:
                reopened.close()
            conn = sqlite3.connect(
                str(Path(tmp) / "evidence_collector.sqlite3"))
            try:
                for sql in ("UPDATE ec_gaps SET source='x'",
                            "DELETE FROM ec_gaps"):
                    with self.assertRaises(sqlite3.Error):
                        conn.execute(sql)
            finally:
                conn.close()

    def test_locked_store_becomes_gap_and_recovers(self):
        with tempfile.TemporaryDirectory() as tmp:
            collector = EvidenceCollector(tmp)
            try:
                collector.append(b"one", source="s")
                external = sqlite3.connect(
                    str(Path(tmp) / "evidence_collector.sqlite3"))
                try:
                    external.execute("BEGIN EXCLUSIVE")
                    outcome = collector.append_isolated(
                        b"blocked", source="s",
                        analytical_callback=lambda r, g: "continued")
                    self.assertEqual(outcome["status"], "gap")
                    self.assertEqual(
                        outcome["analytical_result"], "continued")
                    self.assertFalse(outcome["gap"]["persisted"])
                    self.assertTrue(
                        outcome["gap"]["persistence_error"])
                finally:
                    external.rollback()
                    external.close()
                collector.append(b"after lock", source="s")
                self.assertEqual(collector.count(), 2)
                self.assertTrue(collector.verify_chain()["valid"])
                self.assertEqual(len(collector.collection_gaps()), 1)
            finally:
                collector.close()

    def test_reference_log_failure_isolation_and_atomic_append(self):
        with tempfile.TemporaryDirectory() as tmp:
            collector = EvidenceCollector(tmp)
            try:
                collector.append(b"evidence", source="s")
                external = sqlite3.connect(
                    str(Path(tmp) / "reference_observations.sqlite3"))
                external.execute("DROP TABLE ref_access_log")
                external.commit()
                external.close()
                # No reference figures requested: evidence overhead
                # still returns, log failure stated explicitly.
                summary = collector.overhead_summary()
                self.assertEqual(summary["records"], 1)
                self.assertIsNone(summary["reference_records"])
                self.assertIn("unavailable",
                              summary["reference_log_status"])
                # Reference figures requested but unloggable:
                # fail closed, disclose nothing.
                with self.assertRaises(EvidenceCollectorError):
                    collector.overhead_summary(purpose="evaluation")
                # Append + log are atomic: a failed log write
                # leaves no stored reference record behind.
                with self.assertRaises(sqlite3.Error):
                    collector.append_reference(b"ref", source="s")
                external = sqlite3.connect(
                    str(Path(tmp) / "reference_observations.sqlite3"))
                try:
                    count = external.execute(
                        "SELECT COUNT(*) FROM ref_observations"
                    ).fetchone()[0]
                finally:
                    external.close()
                self.assertEqual(count, 0)
            finally:
                collector.close()


class LoadOverheadTests(unittest.TestCase):
    def test_load_measured_in_isolated_store_synthetic_labelled(self):
        collector = EvidenceCollector(data_kind="lab")
        try:
            collector.append(b"lab record one", source="endpoint_role")
            collector.append(b"lab record two", source="endpoint_role")
            result = collector.measure_overhead_under_load(
                records=200, record_bytes=512)
            self.assertEqual(result["status"], "ok")
            self.assertEqual(result["data_kind"], "synthetic")
            self.assertIn("synthetic", result["measurement_label"])
            self.assertIn("not a lab", result["measurement_label"])
            self.assertEqual(result["records_collected"], 200)
            self.assertEqual(result["records_failed"], 0)
            self.assertEqual(result["gaps"], [])
            self.assertEqual(result["total_bytes_collected"],
                             200 * 512)
            self.assertGreater(
                result["throughput"]["records_per_second"], 0)
            self.assertGreater(
                result["throughput"]["bytes_per_second"], 0)
            self.assertEqual(
                result["append_latency_seconds"]["count"], 200)
            self.assertEqual(result["baseline"]["status"], "ok")
            overhead = result["overhead"]
            self.assertEqual(overhead["status"], "ok")
            self.assertIsNotNone(overhead["delta_seconds"])
            self.assertAlmostEqual(
                overhead["delta_per_record_seconds"] * 200,
                overhead["delta_seconds"])
            self.assertTrue(result["chain_verification"]["valid"])
            # Synthetic load never entered the lab evidence chain.
            self.assertTrue(result["evidence_store_unchanged"])
            self.assertEqual(collector.count(), 2)
        finally:
            collector.close()

    def test_load_temporary_file_and_no_baseline_unavailable(self):
        collector = EvidenceCollector()
        try:
            result = collector.measure_overhead_under_load(
                records=50, record_bytes=128,
                store="temporary_file", baseline=False)
            self.assertEqual(result["records_collected"], 50)
            self.assertEqual(result["baseline"]["status"],
                             "unavailable")
            self.assertEqual(result["overhead"]["status"],
                             "unavailable")
            self.assertIsNone(result["overhead"]["delta_seconds"])
            self.assertEqual(collector.count(), 0)
        finally:
            collector.close()

    def test_load_parameters_validated(self):
        collector = EvidenceCollector()
        try:
            for kwargs in ({"records": 0}, {"records": True},
                           {"record_bytes": -1},
                           {"records": 100000, "record_bytes": 262144},
                           {"store": "lab_disk"}, {"source": "  "}):
                with self.assertRaises(EvidenceCollectorError,
                                       msg=str(kwargs)):
                    collector.measure_overhead_under_load(**kwargs)
        finally:
            collector.close()

    def test_latency_tracker_bounded_sample(self):
        tracker = _LatencyTracker()
        for index in range(_LatencyTracker.CAP + 500):
            tracker.record(0.001 + index * 1e-9)
        stats = tracker.stats("none")
        self.assertEqual(stats["count"], _LatencyTracker.CAP + 500)
        self.assertEqual(stats["sample_count"], _LatencyTracker.CAP)
        self.assertTrue(stats["p95_is_estimate"])
        self.assertIsNotNone(stats["mean_seconds"])


class ChainIntegrityTests(unittest.TestCase):
    def filled(self, tmp):
        collector = EvidenceCollector(tmp)
        for index in range(3):
            collector.append(f"record {index}".encode(), source="s")
        return collector

    def test_tail_truncation_detected_against_external_head(self):
        with tempfile.TemporaryDirectory() as tmp:
            collector = self.filled(tmp)
            head, count = collector.head_hash(), collector.count()
            collector.close()
            conn = sqlite3.connect(
                str(Path(tmp) / "evidence_collector.sqlite3"))
            conn.execute("DROP TRIGGER ec_records_no_delete")
            conn.execute("DELETE FROM ec_records WHERE sequence = 3")
            conn.commit()
            conn.close()
            collector = EvidenceCollector(tmp)
            try:
                # Internally consistent, and says truncation was
                # not checked without external expectations.
                plain = collector.verify_chain()
                self.assertTrue(plain["valid"])
                self.assertIn("not performed",
                              plain["truncation_check"])
                checked = collector.verify_chain(
                    expected_head_hash=head, expected_count=count)
                self.assertFalse(checked["valid"])
                self.assertEqual(checked["first_bad_sequence"], 3)
                self.assertIn("truncated", checked["detail"])
                head_only = collector.verify_chain(
                    expected_head_hash=head)
                self.assertFalse(head_only["valid"])
            finally:
                collector.close()

    def test_extra_forged_record_detected_against_external_head(self):
        collector = EvidenceCollector()
        try:
            collector.append(b"one", source="s")
            head, count = collector.head_hash(), collector.count()
            collector.append(b"forged later", source="s")
            result = collector.verify_chain(
                expected_head_hash=head, expected_count=count)
            self.assertFalse(result["valid"])
            self.assertIn("extra", result["detail"])
            with self.assertRaises(EvidenceCollectorError):
                collector.verify_chain(expected_head_hash="nope")
            with self.assertRaises(EvidenceCollectorError):
                collector.verify_chain(expected_count=-1)
        finally:
            collector.close()

    def test_tampered_row_types_reported_not_crashed(self):
        with tempfile.TemporaryDirectory() as tmp:
            collector = EvidenceCollector(tmp)
            collector.append(b"hello", source="s")
            collector.close()
            conn = sqlite3.connect(
                str(Path(tmp) / "evidence_collector.sqlite3"))
            conn.execute("DROP TRIGGER ec_records_no_update")
            conn.execute("UPDATE ec_records SET raw = 'hello'")
            conn.commit()
            conn.close()
            collector = EvidenceCollector(tmp)
            try:
                result = collector.verify_chain()
                self.assertFalse(result["valid"])
                self.assertEqual(result["first_bad_sequence"], 1)
                self.assertIn("not bytes", result["detail"])
                with self.assertRaises(EvidenceCollectorError):
                    collector.get(1)
            finally:
                collector.close()

    def test_undecodable_text_record_is_integrity_error(self):
        record = EvidenceRecord(
            sequence=1, record_id="r1", source="s",
            collector_id="c1", received_at=TS, raw=b"\xff\xfe",
            raw_kind="text", byte_count=2, content_hash="0" * 64,
            prev_hash="0" * 64, entry_hash="0" * 64)
        with self.assertRaises(EvidenceCollectorError):
            _ = record.text
        as_dict = record.to_dict()
        self.assertIsNone(as_dict["text"])
        self.assertIn("altered", as_dict["text_error"])

    def test_symlinked_and_foreign_store_files_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            framework = Path(tmp) / "framework.sqlite3"
            conn = sqlite3.connect(framework)
            conn.execute("CREATE TABLE framework_data (x)")
            conn.commit()
            conn.close()
            directory = Path(tmp) / "collector"
            directory.mkdir()
            os.symlink(framework,
                       directory / "evidence_collector.sqlite3")
            with self.assertRaises(EvidenceCollectorError):
                EvidenceCollector(directory)
            conn = sqlite3.connect(framework)
            tables = {row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            conn.close()
            self.assertEqual(tables, {"framework_data"})

            directory2 = Path(tmp) / "collector2"
            directory2.mkdir()
            foreign = directory2 / "evidence_collector.sqlite3"
            conn = sqlite3.connect(foreign)
            conn.execute("CREATE TABLE framework_data (x)")
            conn.commit()
            conn.close()
            with self.assertRaises(EvidenceCollectorError):
                EvidenceCollector(directory2)
            conn = sqlite3.connect(foreign)
            tables = {row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            conn.close()
            self.assertEqual(tables, {"framework_data"})

    def test_reference_paging_validated_and_chain_expectations(self):
        collector = EvidenceCollector()
        try:
            meta = collector.append_reference(b"ref", source="s")
            for bad in (-1, True, "1"):
                with self.assertRaises(EvidenceCollectorError):
                    collector.list_reference(
                        purpose="evaluation", after_sequence=bad)
            result = collector.verify_reference_chain(
                purpose="evaluation",
                expected_head_hash=meta["entry_hash"],
                expected_count=1)
            self.assertTrue(result["valid"])
            result = collector.verify_reference_chain(
                purpose="evaluation", expected_count=2)
            self.assertFalse(result["valid"])
            self.assertIn("truncated", result["detail"])
        finally:
            collector.close()


class RelevanceTests(unittest.TestCase):
    def test_linked_through_asset_inside_window_is_relevant(self):
        report = relevance_graph().relevance_report()
        self.assertEqual(report["relevant_ids"], ["ev-1"])
        self.assertEqual(report["verified_relevant_count"], 1)
        self.assertEqual(report["window"]["status"], "known")
        entry = report["evidence"][0]
        self.assertEqual(entry["linked_asset_ids"], ["asset-1"])
        self.assertEqual(entry["time_status"], "inside_window")
        self.assertEqual(entry["integrity_status"], "verified")
        self.assertEqual(entry["flags"], [])

    def test_orphan_evidence_flagged_irrelevant(self):
        graph = relevance_graph()
        graph.add_node({"id": "ev-orphan", "type": "evidence",
                        "timestamp": TS,
                        "original_text": "unlinked fictional line"})
        report = graph.relevance_report()
        self.assertIn("ev-orphan", report["irrelevant_ids"])
        self.assertEqual(report["orphan_evidence_ids"], ["ev-orphan"])
        self.assertIn("ev-orphan", report["orphan_node_ids"])
        entry = [e for e in report["evidence"]
                 if e["evidence_id"] == "ev-orphan"][0]
        self.assertIn("orphan", entry["flags"])
        self.assertIn("not_linked_to_experiment", entry["flags"])

    def test_missing_asset_link_and_wrong_expected_asset(self):
        graph = EvidenceGraph()
        graph.add_node({"id": "exp-1", "type": "experiment",
                        "timestamp": TS, **WINDOW})
        graph.add_node({"id": "ev-1", "type": "evidence",
                        "timestamp": TS, "original_text": "x"})
        graph.add_relationship(link("exp-1", "ev-1"))
        report = graph.relevance_report()
        self.assertEqual(report["relevant_count"], 0)
        self.assertIn("missing_asset_link",
                      report["evidence"][0]["flags"])

        report = relevance_graph().relevance_report(
            asset_ids=["asset-other"])
        self.assertEqual(report["relevant_count"], 0)
        self.assertEqual(report["mismatched_evidence_ids"], ["ev-1"])
        self.assertIn("mismatched_asset",
                      report["evidence"][0]["flags"])
        with self.assertRaises(ValueError):
            relevance_graph().relevance_report(asset_ids="asset-1")

    def test_time_window_strictness(self):
        outside = relevance_graph(
            {"timestamp": "2027-01-02T12:00:00+00:00"}
        ).relevance_report()
        self.assertEqual(outside["relevant_count"], 0)
        self.assertIn("outside_time_window",
                      outside["evidence"][0]["flags"])
        self.assertEqual(outside["mismatched_evidence_ids"], ["ev-1"])

        no_window = relevance_graph(window=False).relevance_report()
        self.assertEqual(no_window["window"]["status"], "unavailable")
        self.assertEqual(no_window["relevant_count"], 0)
        self.assertIn("time_window_unverifiable",
                      no_window["evidence"][0]["flags"])

        graph = relevance_graph()
        graph._nodes["ev-1"]["timestamp"] = None
        missing = graph.relevance_report()
        self.assertIn("missing_timestamp",
                      missing["evidence"][0]["flags"])
        self.assertEqual(missing["relevant_count"], 0)

        # Explicit window parameters override the node's.
        explicit = relevance_graph(window=False).relevance_report(
            window_start=WINDOW["window_start"],
            window_end=WINDOW["window_end"])
        self.assertEqual(explicit["relevant_ids"], ["ev-1"])
        with self.assertRaises(ValueError):
            relevance_graph().relevance_report(
                window_start=WINDOW["window_end"],
                window_end=WINDOW["window_start"])

    def test_claimed_linkage_mismatch_detected(self):
        wrong_exp = relevance_graph(
            {"experiment_id": "exp-other"}).relevance_report()
        self.assertIn("mismatched_experiment",
                      wrong_exp["evidence"][0]["flags"])
        self.assertEqual(wrong_exp["relevant_count"], 0)

        unlinked_claim = relevance_graph(
            {"asset_id": "asset-claimed-only"}).relevance_report()
        self.assertIn("mismatched_asset",
                      unlinked_claim["evidence"][0]["flags"])
        self.assertEqual(unlinked_claim["relevant_count"], 0)

        agreeing = relevance_graph(
            {"experiment_id": "exp-1", "asset_id": "asset-1"}
        ).relevance_report()
        self.assertEqual(agreeing["relevant_ids"], ["ev-1"])

    def test_integrity_failed_and_unverifiable_distinguished(self):
        graph = relevance_graph()
        # Simulate a stored original altered after recording.
        graph._nodes["ev-1"]["original_text"] = "tampered line"
        report = graph.relevance_report()
        self.assertEqual(report["integrity_failed_ids"], ["ev-1"])
        self.assertEqual(report["relevant_count"], 0)
        self.assertIn("integrity_failed",
                      report["evidence"][0]["flags"])

        hash_only = relevance_graph(
            {"original_text": None,
             "original_sha256": sha256_text("fictional original")})
        report = hash_only.relevance_report()
        self.assertEqual(report["relevant_ids"], ["ev-1"])
        self.assertEqual(report["verified_relevant_count"], 0)
        self.assertEqual(report["integrity_unverifiable_ids"],
                         ["ev-1"])

    def test_no_experiment_anchor_and_dict_input(self):
        graph = EvidenceGraph()
        graph.add_node({"id": "ev-1", "type": "evidence",
                        "timestamp": TS, "original_text": "x"})
        report = relevance_report(graph.to_dict())
        self.assertIsNone(report["experiment_id"])
        self.assertEqual(report["relevant_count"], 0)
        self.assertIn("no_experiment_anchor",
                      report["evidence"][0]["flags"])

    def test_model_validation_fixes(self):
        graph = relevance_graph()
        for fields in ({"source": 123}, {"title": 123},
                       {"human_description": 123},
                       {"description": "a",
                        "human_description": "b"}):
            with self.assertRaises(ValueError, msg=str(fields)):
                graph.update_node("ev-1", **fields)
        self.assertFalse(verify_original(
            {"id": "x", "original_text": 123,
             "original_sha256": "0" * 64})["verified"])
        with self.assertRaises(ValueError):
            EvidenceGraph.from_dict({"nodes": {"ev-1": {}}})


class GroundTruthIntegrityTests(unittest.TestCase):
    def store_with_record(self, tmp):
        path = str(Path(tmp) / "gt.sqlite3")
        store = GroundTruthStore(path)
        meta = store.add_record(
            kind="independent_observation",
            source="independent_observer",
            payload={"items": ["evt-1", "evt-2"]}, gt_id="gt-1",
            exercise_id="EX-1", instance_id="inst-1")
        return path, store, meta

    def test_metadata_tamper_detected_everywhere(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, store, _meta = self.store_with_record(tmp)
            store.close()
            conn = sqlite3.connect(path)
            conn.execute(
                "UPDATE gt_records SET verification_status='verified',"
                " verifier='mallory', verifier_role='instructor',"
                " source='instructor' WHERE gt_id='gt-1'")
            conn.commit()
            # Access log itself is append-only now.
            for sql in ("UPDATE gt_access_log SET allowed=0",
                        "DELETE FROM gt_access_log"):
                with self.assertRaises(sqlite3.Error):
                    conn.execute(sql)
            conn.close()
            store = GroundTruthStore(path)
            try:
                with self.assertRaises(GroundTruthError):
                    store.get_record("gt-1", purpose="evaluation")
                with self.assertRaises(GroundTruthError):
                    store.list_records(purpose="evaluation")
                with self.assertRaises(GroundTruthError):
                    store.summary(purpose="evaluation")
                with self.assertRaises(GroundTruthError):
                    store.compare_to_ground_truth(
                        ["evt-1"], "gt-1", require_verified=True)
                log = store.access_log(purpose="evaluation")
                refused = [e for e in log if not e["allowed"]]
                self.assertGreaterEqual(len(refused), 4)
            finally:
                store.close()

    def test_verify_record_cannot_launder_tampered_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, store, _meta = self.store_with_record(tmp)
            store.close()
            conn = sqlite3.connect(path)
            conn.execute(
                "UPDATE gt_records SET payload_json=? WHERE gt_id='gt-1'",
                ('{"items": ["evt-forged"]}',))
            conn.commit()
            conn.close()
            store = GroundTruthStore(path)
            try:
                with self.assertRaises(GroundTruthError):
                    store.verify_record(
                        "gt-1", verifier="fictional.instructor",
                        verifier_role="instructor")
            finally:
                store.close()

    def test_invalid_payload_json_is_logged_integrity_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, store, _meta = self.store_with_record(tmp)
            store.close()
            conn = sqlite3.connect(path)
            conn.execute(
                "UPDATE gt_records SET payload_json='not json'"
                " WHERE gt_id='gt-1'")
            conn.commit()
            conn.close()
            store = GroundTruthStore(path)
            try:
                with self.assertRaises(GroundTruthError):
                    store.get_record("gt-1", purpose="evaluation",
                                     actor="evaluator")
                log = store.access_log(purpose="evaluation")
                self.assertTrue(any(
                    e["action"] == "get_record" and not e["allowed"]
                    for e in log))
            finally:
                store.close()

    def test_deeply_nested_detection_source_refused(self):
        store = GroundTruthStore()
        try:
            with self.assertRaises(GroundTruthError):
                store.add_independent_observation(payload={
                    "items": [{"id": "evt-1",
                               "provenance": {
                                   "source": "detection_engine"}}]})
            with self.assertRaises(GroundTruthError):
                store.add_independent_observation(payload={
                    "items": ["evt-1"],
                    "meta": {"nested": [{"source": "twin"}]}})
            self.assertEqual(
                store.summary(purpose="evaluation")["record_count"], 0)
            with self.assertRaises(GroundTruthError):
                store.add_independent_observation(
                    payload={"items": []}, title=123)
        finally:
            store.close()

    def test_compare_linkage_and_universe_mismatch_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            _path, store, _meta = self.store_with_record(tmp)
            try:
                ok = store.compare_to_ground_truth(
                    ["evt-1"], "gt-1", expected_exercise_id="EX-1",
                    expected_instance_id="inst-1")
                self.assertEqual(ok["tp"], 1)
                with self.assertRaises(AccessRefusedError):
                    store.compare_to_ground_truth(
                        ["evt-1"], "gt-1",
                        expected_exercise_id="EX-other")
                with self.assertRaises(GroundTruthError):
                    store.compare_to_ground_truth(
                        ["evt-1", "evt-outside"], "gt-1",
                        universe=["evt-1", "evt-2"])
                log = store.access_log(purpose="evaluation")
                refused = [e for e in log
                           if e["action"] == "compare_to_ground_truth"
                           and not e["allowed"]]
                self.assertEqual(len(refused), 2)
            finally:
                store.close()

    def test_legacy_record_without_hash_refused_not_trusted(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "legacy.sqlite3")
            conn = sqlite3.connect(path)
            conn.execute(
                "CREATE TABLE gt_records ("
                " gt_id TEXT PRIMARY KEY, kind TEXT NOT NULL,"
                " source TEXT NOT NULL, title TEXT NOT NULL DEFAULT '',"
                " exercise_id TEXT, instance_id TEXT,"
                " data_kind TEXT NOT NULL, payload_json TEXT NOT NULL,"
                " payload_hash TEXT NOT NULL,"
                " item_count INTEGER NOT NULL,"
                " verification_status TEXT NOT NULL, verifier TEXT,"
                " verifier_role TEXT,"
                " recorded_by TEXT NOT NULL DEFAULT '',"
                " created_at TEXT NOT NULL, updated_at TEXT NOT NULL)")
            conn.execute(
                "INSERT INTO gt_records VALUES ('gt-old',"
                " 'independent_observation', 'independent_observer',"
                " '', NULL, NULL, 'synthetic',"
                " '{\"items\": [\"evt-1\"]}', ?, 1, 'unverified',"
                " NULL, NULL, '', ?, ?)",
                ("0" * 64, TS, TS))
            conn.commit()
            conn.close()
            store = GroundTruthStore(path)  # adds record_hash column
            try:
                with self.assertRaises(GroundTruthError) as caught:
                    store.get_record("gt-old", purpose="evaluation")
                self.assertIn("integrity-unverifiable",
                              str(caught.exception))
            finally:
                store.close()

    def test_closed_store_typed_errors(self):
        store = GroundTruthStore()
        store.add_independent_observation(payload={"items": ["evt-1"]},
                                          gt_id="gt-1")
        store.close()
        store.close()
        for call in (
                lambda: store.get_record("gt-1",
                                         purpose="evaluation"),
                lambda: store.add_independent_observation(
                    payload={"items": []}),
                lambda: store.summary(purpose="evaluation")):
            with self.assertRaises(GroundTruthError):
                call()


if __name__ == "__main__":
    unittest.main()
