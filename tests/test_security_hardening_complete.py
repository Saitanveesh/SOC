"""Security/performance/reliability hardening (agent 8 owned files).

Covers BAS approval binding/expiry, explicit undefined posture/AI
rates, AI response handling, training-contamination guards and
backup manifest enforcement. Synthetic data only.
"""

import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import helpers  # noqa: F401  (path setup)
from soc import ai_service, bas
from soc.backup import create_backup, manifest_path_for, restore_backup
from soc.mode import (
    REQUIRED_ISOLATION_CHECKS,
    LabConfig,
    is_training_record,
    lab_start_errors,
    operational_records,
    partition_training_records,
)
from soc.posture import assess_posture

NOW = datetime(2027, 1, 2, 9, 0, tzinfo=timezone.utc)


def approval(simulation_id, **extra):
    base = {
        "approved_by": "instructor",
        "approved_at": NOW.isoformat(),
        "simulation_id": simulation_id,
    }
    base.update(extra)
    return base


class BasApprovalTests(unittest.TestCase):
    def setUp(self):
        self.simulation_id = bas.list_simulations()[0]["simulation_id"]

    def run_live(self, appr, **kw):
        return bas.run_simulation(
            self.simulation_id, [], live_exercise=True,
            instructor_approval=appr, now=NOW, **kw)

    def test_bound_fresh_approval_passes_and_records_expiry(self):
        result = self.run_live(approval(self.simulation_id))
        self.assertEqual(
            result["instructor_approval"]["simulation_ids"],
            [self.simulation_id])
        self.assertIn("expires_at", result["instructor_approval"])

    def test_campaign_binding_by_simulation_ids_and_technique(self):
        result = self.run_live({
            "approved_by": "instructor",
            "approved_at": NOW.isoformat(),
            "simulation_ids": [self.simulation_id, "BAS-T1110"],
            "expires_at": (NOW + timedelta(days=2)).isoformat(),
        })
        self.assertEqual(result["status"], "fail")  # no rules supplied
        technique = bas.list_simulations()[0]["technique"]
        self.run_live({
            "approved_by": "instructor",
            "approved_at": NOW.isoformat(),
            "technique": technique,
        })

    def test_unbound_approval_rejected(self):
        with self.assertRaises(ValueError):
            self.run_live({
                "approved_by": "instructor",
                "approved_at": NOW.isoformat(),
            })

    def test_approval_for_other_simulation_rejected(self):
        with self.assertRaises(ValueError):
            self.run_live(approval("BAS-T1110"))

    def test_expired_and_future_approvals_rejected(self):
        with self.assertRaises(ValueError):  # default 24h lifetime
            self.run_live(approval(
                self.simulation_id,
                approved_at=(NOW - timedelta(days=2)).isoformat()))
        with self.assertRaises(ValueError):
            self.run_live(approval(
                self.simulation_id,
                expires_at=(NOW - timedelta(hours=1)).isoformat(),
                approved_at=(NOW - timedelta(hours=2)).isoformat()))
        with self.assertRaises(ValueError):
            self.run_live(approval(
                self.simulation_id,
                approved_at=(NOW + timedelta(hours=1)).isoformat()))

    def test_overlong_and_unknown_field_approvals_rejected(self):
        with self.assertRaises(ValueError):
            self.run_live(approval(
                self.simulation_id,
                expires_at=(NOW + timedelta(days=30)).isoformat()))
        with self.assertRaises(ValueError):
            self.run_live(approval(self.simulation_id, admin=True))

    def test_exercise_binding_mismatch_rejected(self):
        with self.assertRaises(ValueError):
            self.run_live(
                approval(self.simulation_id, exercise_id="EX-1"),
                exercise_id="EX-2")
        self.run_live(
            approval(self.simulation_id, exercise_id="EX-1"),
            exercise_id="EX-1")

    def test_resource_caps(self):
        with self.assertRaises(ValueError):
            bas.run_simulation(
                self.simulation_id, [{}] * (bas.MAX_RULES + 1))
        with self.assertRaises(ValueError):
            bas.run_replay_evaluation(
                [{}] * (bas.MAX_REPLAY_RECORDS + 1), [], [])


class PostureUndefinedRateTests(unittest.TestCase):
    def test_nan_inf_and_negative_never_score_100(self):
        result = assess_posture(
            {"nodes": []}, coverage=float("nan"),
            compliance={"score": float("inf"),
                        "confidence": float("nan")},
            incidents={"open": -5},
            recovery={"passed": 0, "total": 0})
        self.assertIsNone(result["range"]["score"])
        self.assertFalse(result["range"]["rate_defined"])
        self.assertTrue(result["range"]["undefined_reason"])
        for component in result["range"]["components"].values():
            self.assertFalse(component["rate_defined"])
            self.assertTrue(component["undefined_reason"])

    def test_zero_denominator_coverage_is_explicitly_undefined(self):
        component = assess_posture(
            {"nodes": []},
            coverage={"summary": {"total": 0, "validated": 0}},
        )["range"]["components"]["coverage"]
        self.assertIsNone(component["score"])
        self.assertIn("undefined", component["undefined_reason"])
        self.assertIn("0 techniques", component["undefined_reason"])

    def test_inconsistent_coverage_counts_undefined(self):
        component = assess_posture(
            {"nodes": []},
            coverage={"summary": {"total": 2, "validated": 5,
                                  "blind": -3}},
        )["range"]["components"]["coverage"]
        self.assertIsNone(component["score"])

    def test_passed_total_rate(self):
        component = assess_posture(
            {"nodes": []}, compliance={"passed": 3, "total": 4},
        )["range"]["components"]["compliance"]
        self.assertEqual(component["score"], 75.0)
        self.assertTrue(component["rate_defined"])
        bad = assess_posture(
            {"nodes": []}, compliance={"passed": 5, "total": 4},
        )["range"]["components"]["compliance"]
        self.assertIsNone(bad["score"])


class AiHardeningTests(unittest.TestCase):
    def test_undefined_precision_recall_explicit(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cases.json"
            path.write_text(json.dumps({"cases": [{
                "case_id": "C1", "label": "no_alert",
                "event_types": []}]}))
            metrics = ai_service.evaluate(path)
        self.assertIsNone(metrics["precision"])
        self.assertIsNone(metrics["recall"])
        self.assertFalse(metrics["precision_defined"])
        self.assertFalse(metrics["recall_defined"])
        self.assertIn("undefined", metrics["precision_undefined_reason"])
        self.assertIn("undefined", metrics["recall_undefined_reason"])

    def test_malformed_cases_file_not_silent_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cases.json"
            for payload in ('{"cases": []}', '{"cases": [{"label": "x"}]}',
                            'not json'):
                path.write_text(payload)
                with self.assertRaises(ValueError, msg=payload):
                    ai_service.evaluate(path)

    def test_nan_confidence_not_full_confidence(self):
        ranked = ai_service.rank_recommendations([{
            "title": "x", "severity": "critical",
            "confidence": float("nan")}])
        self.assertEqual(ranked[0]["confidence"], 0.5)
        self.assertEqual(ranked[0]["rank_score"], 2.0)

    def test_analyse_limit_validated(self):
        class Store:
            def query(self, **kw):
                return []

            def get_event(self, event_id):
                return None

        for bad in (0, -1, 10 ** 9, True, "10"):
            with self.assertRaises(ValueError, msg=str(bad)):
                ai_service.analyse_events(
                    Store(), instance_id="PTI-01",
                    exercise_id="EX-1", limit=bad)

    def test_synthetic_labelling_honest(self):
        class Store:
            def __init__(self, events):
                self.events = events

            def query(self, **kw):
                return self.events

            def get_event(self, event_id):
                return {"event_id": event_id}

        lab = ai_service.analyse_events(
            Store([{"event_id": "E1", "kind": "endpoint_event",
                    "event_type": "authentication_success",
                    "severity": "info", "synthetic": False}]),
            instance_id="PTI-01", exercise_id="EX-1", ai_enabled=False)
        self.assertFalse(lab["synthetic_only"])
        self.assertEqual(lab["synthetic_event_count"], 0)

    def test_model_client_rejects_oversized_request(self):
        client = ai_service.LocalHTTPModelClient("http://127.0.0.1:9/x")
        with self.assertRaises(RuntimeError):
            client.analyse({"blob": "x" * (ai_service.MAX_REQUEST_BYTES + 1)})


class TrainingContaminationTests(unittest.TestCase):
    RECORDS = [
        {"event_id": "E1", "source": "wazuh"},
        {"event_id": "E2", "synthetic": True},
        {"event_id": "E3", "source": "demo"},
        {"event_id": "E4", "mock": True},
        {"event_id": "E5", "exercise_id": "EX-1", "source": "sysmon"},
    ]

    def test_partition(self):
        operational, training = partition_training_records(self.RECORDS)
        self.assertEqual(
            [r["event_id"] for r in operational], ["E1", "E5"])
        self.assertEqual(
            [r["event_id"] for r in training], ["E2", "E3", "E4"])
        self.assertFalse(is_training_record(self.RECORDS[4]))

    def test_lab_operational_query_rejects_training(self):
        with self.assertRaises(ValueError) as caught:
            operational_records(self.RECORDS, "laboratory")
        self.assertIn("E2", str(caught.exception))
        clean = [self.RECORDS[0], self.RECORDS[4]]
        self.assertEqual(operational_records(clean, "laboratory"), clean)
        self.assertEqual(
            operational_records(self.RECORDS, "development"),
            self.RECORDS)


class LabGateTests(unittest.TestCase):
    def config(self, **overrides):
        data = {
            "mode": "laboratory",
            "isolation": {
                "verified_by": "lab lead",
                "verified_at": "2027-01-01T09:00:00+00:00",
                "checks": {k: True for k in REQUIRED_ISOLATION_CHECKS},
            },
        }
        data.update(overrides)
        return LabConfig.from_dict(data)

    def platform(self):
        class Platform:
            def list_users(self):
                return [{"username": "lead", "role": "admin"}]

            def get_setting(self, key, default=None):
                return default

        return Platform()

    def test_remote_management_needs_tls_in_lab(self):
        config = self.config(
            bind_host="192.0.2.20", allow_remote_management=True)
        errors = lab_start_errors(self.platform(), config)
        self.assertTrue(any("TLS" in e for e in errors), errors)
        config = self.config(
            bind_host="192.0.2.20", allow_remote_management=True,
            security={"tls_cert_path": "/tmp/c.pem",
                      "tls_key_path": "/tmp/k.pem",
                      "require_tls": True})
        self.assertEqual(lab_start_errors(self.platform(), config), [])

    def test_future_isolation_attestation_rejected(self):
        config = self.config(isolation={
            "verified_by": "lab lead",
            "verified_at": "2999-01-01T09:00:00+00:00",
            "checks": {k: True for k in REQUIRED_ISOLATION_CHECKS},
        })
        self.assertTrue(any(
            "future" in e for e in config.isolation.problems()))


class BackupHardeningTests(unittest.TestCase):
    def make_db(self, path):
        db = sqlite3.connect(path)
        db.execute("CREATE TABLE t (id INTEGER)")
        db.execute("INSERT INTO t VALUES (1)")
        db.commit()
        db.close()

    def test_restore_require_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_db(root / "soc.db")
            create_backup(root / "soc.db", root / "backup.db")
            manifest_path_for(root / "backup.db").unlink()
            with self.assertRaises(ValueError):
                restore_backup(
                    root / "backup.db", root / "out.db",
                    require_manifest=True)
            self.assertFalse((root / "out.db").exists())

    def test_malformed_manifest_counts_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_db(root / "soc.db")
            create_backup(root / "soc.db", root / "backup.db")
            manifest = manifest_path_for(root / "backup.db")
            data = json.loads(manifest.read_text())
            data["total_rows"] = 999
            manifest.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                restore_backup(root / "backup.db", root / "out.db")


if __name__ == "__main__":
    unittest.main()
