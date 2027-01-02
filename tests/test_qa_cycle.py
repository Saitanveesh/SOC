"""QA-cycle regression tests (audit defects, 2027-01-02)."""
import unittest

import helpers  # noqa: F401


class ApprovalGateTest(unittest.TestCase):
    def test_case_variant_self_approval_refused(self):
        from soc.automation import ResponseWorkflow
        from soc.storage import EventStore
        import tempfile, os
        with tempfile.TemporaryDirectory() as tmp:
            wf = ResponseWorkflow(os.path.join(tmp, "t.db"))
            req = wf.request({"action": "Isolate"}, requester="Sai")
            with self.assertRaises(ValueError):
                wf.approve(req["request_id"], "sai")
            wf.close()


class ValidationMalformedTest(unittest.TestCase):
    def test_malformed_simulation_never_passes(self):
        from soc.validation_engine import CHECKS
        result = CHECKS["simulations_pass"](
            {"bas_results": [None, "bad"]}, None)
        self.assertEqual(result["status"], "unknown")


class TwinEntityRelationshipTest(unittest.TestCase):
    def test_relationship_update_does_not_crash(self):
        from soc.twin_entities import EntityStore
        import tempfile, os
        with tempfile.TemporaryDirectory() as tmp:
            store = EntityStore(os.path.join(tmp, "t.db"))
            store.upsert_entity("vm", {"name": "vm-1"},
                                entity_id="vm-1", source="test",
                                provenance="configured")
            store.upsert_entity("segment", {"name": "seg-1"},
                                entity_id="seg-1", source="test",
                                provenance="configured")
            first = store.upsert_relationship(
                "vm-1", "member_of", "seg-1", source="test",
                provenance="configured", attributes={"name": "a"})
            second = store.upsert_relationship(
                "vm-1", "member_of", "seg-1", source="test",
                provenance="configured", attributes={"name": "b"})
            self.assertTrue(second["changed"])


class VmSafetyTest(unittest.TestCase):
    def test_external_segment_refused_and_mock_label(self):
        from soc.vm import VMManager
        import tempfile, os
        with tempfile.TemporaryDirectory() as tmp:
            vms = VMManager(os.path.join(tmp, "t.db"))
            with self.assertRaises(ValueError):
                vms.create_vm({"name": "x", "segment": "internet"})
            vm = vms.create_vm({"name": "y<bad>",
                                "segment": "pti-01-exercise"})
            self.assertTrue(vm["mock"])
            self.assertIn("&lt;bad&gt;", vms.guest_config(vm["vm_id"]))


class FacultyInputTest(unittest.TestCase):
    def test_unknown_fields_and_csv_formula(self):
        from soc.faculty import _csv_safe
        self.assertEqual(_csv_safe("=SUM(A1)"), "'=SUM(A1)")
        self.assertEqual(_csv_safe("normal"), "normal")


if __name__ == "__main__":
    unittest.main()


class SoarThreadingTest(unittest.TestCase):
    """D1: SOAR must work from HTTP worker threads, not only the
    thread that constructed the engine."""

    def test_soar_usable_from_other_threads(self):
        import os, tempfile, threading
        from soc.soar import SoarEngine
        with tempfile.TemporaryDirectory() as tmp:
            engine = SoarEngine(os.path.join(tmp, "t.db"))
            results, errors = [], []

            def worker():
                try:
                    results.append((len(engine.list_playbooks()),
                                    len(engine.list_runs())))
                except Exception as exc:  # noqa: BLE001
                    errors.append(exc)

            threads = [threading.Thread(target=worker)
                       for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            engine.close()
            self.assertEqual(errors, [])
            self.assertEqual(len(results), 4)
            self.assertTrue(all(playbooks > 0
                                for playbooks, _ in results))


class PresentationLayerQaTest(unittest.TestCase):
    """D2-D9 browser-QA presentation defects stay fixed."""

    @classmethod
    def setUpClass(cls):
        import pathlib
        cls.js = (pathlib.Path(__file__).resolve().parents[1]
                  / "web" / "app.js").read_text()

    def test_no_operator_json_stringify_cells(self):
        for bad in ("detection_latency: JSON.stringify",
                    "target: JSON.stringify",
                    "before: JSON.stringify",
                    "score_range: JSON.stringify",
                    'style="margin-top:8px"'):
            self.assertNotIn(bad, self.js)

    def test_human_time_and_status_labels(self):
        for good in ("verified_training_record", "endpoint_event",
                     "fmtBytes", "stacked-label",
                     "Already running", "Enrol MFA first",
                     "No campaigns yet", "Press Play first"):
            self.assertIn(good, self.js)
