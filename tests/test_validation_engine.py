"""Continuous validation campaign tests.

Context shapes mirror what the rest of SOC produces (coverage
summary/matrix, compliance-style controls, posture range score,
labelled validation totals). Built-in rule counts and techniques
are read dynamically, never hard-coded.
"""

import copy
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    import helpers  # noqa: F401  (sets up sys.path)
except ModuleNotFoundError:  # run as tests.test_* from the repo root
    from tests import helpers  # noqa: F401
from soc import bas, validation_engine as ve
from soc.detection import BUILTIN_RULES


def good_context():
    return {
        "rules": copy.deepcopy(BUILTIN_RULES),
        "coverage": {
            "summary": {
                "total": 10,
                "validated": 8,
                "configured": 2,
                "blind": 0,
                "telemetry_missing": 0,
                "validated_percent": 80.0,
                "configured_percent": 100.0,
            },
            "matrix": [
                {"technique": "T1110", "status": "validated"},
                {"technique": "T1136", "status": "configured"},
            ],
        },
        "controls": [
            {"name": "networks_separate", "passed": True},
            {"name": "snapshot_required", "passed": True},
        ],
        "posture": {"range": {"score": 82.0, "confidence_percent": 75.0}},
        "gaps": [{"id": "gap-1", "severity": "low"}],
        "validation_run": {"totals": {"tp": 10, "fp": 0, "fn": 0}},
    }


def first_simulation_id():
    return bas.list_simulations()[0]["simulation_id"]


class CampaignCrudTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "soc.db"
        self.store = ve.CampaignStore(self.db_path)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def create(self, **overrides):
        definition = {
            "name": "Weekly validation",
            "checks": ["no_blind_techniques", "controls_no_failures"],
            "simulations": [first_simulation_id()],
            "instance_id": "PTI-01",
            "schedule_interval_minutes": 60,
        }
        definition.update(overrides)
        return ve.create_campaign(self.store, definition, "instructor")

    def test_create_list_get(self):
        campaign = self.create()
        self.assertEqual(campaign["name"], "Weekly validation")
        self.assertEqual(campaign["instance_id"], "PTI-01")
        self.assertEqual(campaign["schedule_interval_minutes"], 60)
        self.assertIsNotNone(campaign["next_run_at"])
        self.assertIsNone(campaign["last_run_at"])
        self.assertEqual(
            [c["id"] for c in ve.list_campaigns(self.store)],
            [campaign["id"]],
        )
        self.assertEqual(
            ve.get_campaign(self.store, campaign["id"])["id"],
            campaign["id"],
        )
        self.assertIsNone(ve.get_campaign(self.store, 9999))
        self.assertIsNone(ve.latest_run(self.store, campaign["id"]))
        self.assertEqual(ve.list_runs(self.store, campaign["id"]), [])

    def test_validate_campaign_plain_errors(self):
        errors = ve.validate_campaign(
            {
                "name": "",
                "checks": ["no_such_check"],
                "simulations": ["BAS-NOPE"],
                "instance_id": "",
                "schedule_interval_minutes": 0,
                "surprise": True,
            }
        )
        joined = "; ".join(errors)
        for fragment in (
            "name", "no_such_check", "BAS-NOPE", "instance_id",
            "schedule_interval_minutes", "surprise",
        ):
            self.assertIn(fragment, joined)
        with self.assertRaises(ValueError):
            ve.create_campaign(
                self.store, {"name": "x", "instance_id": "PTI-01"},
                "instructor",
            )

    def test_check_params_forms_normalised(self):
        campaign = self.create(
            checks=[
                {"check_id": "posture_at_least", "threshold": 70},
                "coverage_validated_at_least",
            ],
            check_params={"coverage_validated_at_least": {"threshold": 25}},
            simulations=[],
        )
        self.assertEqual(
            campaign["definition"]["checks"],
            ["posture_at_least", "coverage_validated_at_least"],
        )
        self.assertEqual(
            campaign["definition"]["check_params"]
            ["posture_at_least"]["threshold"],
            70,
        )
        run = ve.run_campaign(self.store, campaign["id"], good_context())
        self.assertEqual(run["result"]["outcome"], "pass", run)

    def test_due_campaigns_and_next_run(self):
        scheduled = self.create()
        unscheduled = self.create(
            name="Manual only", schedule_interval_minutes=None
        )
        now = datetime.now(timezone.utc)
        due_ids = [c["id"] for c in ve.due_campaigns(self.store, now)]
        self.assertIn(scheduled["id"], due_ids)
        self.assertNotIn(unscheduled["id"], due_ids)

        run = ve.run_campaign(
            self.store, scheduled["id"], good_context(), now=now
        )
        self.assertEqual(run["status"], "completed")
        campaign = ve.get_campaign(self.store, scheduled["id"])
        self.assertIsNotNone(campaign["last_run_at"])
        next_run = datetime.fromisoformat(campaign["next_run_at"])
        last_run = datetime.fromisoformat(campaign["last_run_at"])
        self.assertEqual(next_run - last_run, timedelta(minutes=60))
        self.assertNotIn(
            scheduled["id"],
            [c["id"] for c in ve.due_campaigns(self.store, now)],
        )
        later = next_run + timedelta(minutes=1)
        self.assertIn(
            scheduled["id"],
            [c["id"] for c in ve.due_campaigns(self.store, later)],
        )
        self.assertEqual(
            ve.compute_next_run(last_run, 60), campaign["next_run_at"]
        )
        self.assertIsNone(ve.compute_next_run(last_run, None))


class CheckTests(unittest.TestCase):
    def check(self, check_id, context, params=None):
        return ve.CHECKS[check_id](context, params)

    def test_all_checks_pass_on_good_context(self):
        context = good_context()
        context["bas_results"] = [
            bas.run_simulation(
                first_simulation_id(), copy.deepcopy(BUILTIN_RULES)
            )
        ]
        for check_id in ve.CHECKS:
            result = self.check(check_id, context)
            self.assertEqual(result["status"], "pass", result)
            self.assertEqual(result["check_id"], check_id)
            self.assertTrue(result["evidence"])

    def test_all_checks_unknown_on_missing_input(self):
        for check_id in ve.CHECKS:
            result = self.check(check_id, {})
            self.assertEqual(result["status"], "unknown", result)
            self.assertIsNone(result["observed"])

    def test_check_failures(self):
        context = good_context()
        context["coverage"]["summary"]["validated_percent"] = 10.0
        context["coverage"]["matrix"].append(
            {"technique": "T9999", "status": "blind"}
        )
        context["controls"].append(
            {"name": "offline_ai", "passed": False}
        )
        context["posture"] = {"score": 20.0, "confidence": 90.0}
        context["gaps"] = [{"id": "gap-high", "severity": "high"}]
        context["validation_run"] = {"totals": {"tp": 5, "fp": 1, "fn": 2}}
        context["bas_results"] = [
            {"simulation_id": "BAS-X", "status": "fail", "missed": ["R"]}
        ]
        for check_id in ve.CHECKS:
            result = self.check(check_id, context)
            self.assertEqual(result["status"], "fail", result)

    def test_threshold_params(self):
        context = good_context()
        self.assertEqual(
            self.check(
                "coverage_validated_at_least", context,
                {"threshold": 90},
            )["status"],
            "fail",
        )
        self.assertEqual(
            self.check(
                "posture_at_least", context, {"threshold": 82}
            )["status"],
            "pass",
        )

    def test_controls_unknown_state_is_not_a_pass(self):
        context = {"controls": [{"name": "mystery", "status": "unknown"}]}
        result = self.check("controls_no_failures", context)
        self.assertEqual(result["status"], "unknown")

    def test_controls_fall_back_to_twin(self):
        context = {
            "twin": {
                "controls": [
                    {"name": "wazuh", "provenance": "observed"},
                ]
            }
        }
        result = self.check("controls_no_failures", context)
        self.assertEqual(result["status"], "pass", result)
        # Configured is not observed: unknown, never a pass.
        context["twin"]["controls"].append(
            {"name": "zeek", "provenance": "configured"}
        )
        result = self.check("controls_no_failures", context)
        self.assertEqual(result["status"], "unknown", result)

    def test_gaps_empty_list_passes_missing_is_unknown(self):
        self.assertEqual(
            self.check("gaps_no_high", {"gaps": []})["status"], "pass"
        )
        self.assertEqual(
            self.check("gaps_no_high", {})["status"], "unknown"
        )


class RunCampaignTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "soc.db"
        self.store = ve.CampaignStore(self.db_path)
        self.campaign = ve.create_campaign(
            self.store,
            {
                "name": "Full validation",
                "checks": sorted(ve.CHECKS),
                "simulations": [first_simulation_id()],
                "instance_id": "PTI-01",
                "schedule_interval_minutes": 1440,
            },
            "instructor",
        )

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_run_passes_and_records(self):
        run = ve.run_campaign(
            self.store, self.campaign["id"], good_context()
        )
        self.assertEqual(run["status"], "completed")
        self.assertFalse(run["cached"])
        self.assertEqual(run["result"]["outcome"], "pass", run)
        self.assertEqual(run["result"]["failures"], [])
        self.assertEqual(len(run["input_hash"]), 64)
        self.assertEqual(
            run["result"]["simulations"][0]["status"], "pass"
        )
        self.assertEqual(
            ve.latest_run(self.store, self.campaign["id"])["id"],
            run["id"],
        )
        self.assertEqual(
            len(ve.list_runs(self.store, self.campaign["id"])), 1
        )

    def test_run_failure_reporting(self):
        context = good_context()
        context["controls"] = [{"name": "offline_ai", "passed": False}]
        context["rules"] = []  # simulation must miss its rule
        run = ve.run_campaign(self.store, self.campaign["id"], context)
        self.assertEqual(run["status"], "completed")
        self.assertEqual(run["result"]["outcome"], "fail")
        failure_ids = {f["id"] for f in run["result"]["failures"]}
        self.assertIn("controls_no_failures", failure_ids)
        self.assertIn("simulations_pass", failure_ids)
        self.assertIn(first_simulation_id(), failure_ids)

    def test_run_unknown_outcome_on_missing_context(self):
        run = ve.run_campaign(self.store, self.campaign["id"], {})
        self.assertEqual(run["result"]["outcome"], "fail")
        # Simulation with no rules fails; checks without input are
        # unknown, never pass.
        statuses = {
            c["check_id"]: c["status"] for c in run["result"]["checks"]
        }
        self.assertEqual(statuses["no_blind_techniques"], "unknown")
        self.assertEqual(statuses["posture_at_least"], "unknown")

    def test_incremental_cache_hit_and_miss(self):
        context = good_context()
        first = ve.run_campaign(self.store, self.campaign["id"], context)
        second = ve.run_campaign(
            self.store, self.campaign["id"], good_context()
        )
        self.assertTrue(second["cached"])
        self.assertEqual(second["id"], first["id"])
        self.assertIn("not re-executed", second["note"])
        self.assertEqual(
            len(ve.list_runs(self.store, self.campaign["id"])), 1
        )

        forced = ve.run_campaign(
            self.store, self.campaign["id"], good_context(), force=True
        )
        self.assertFalse(forced["cached"])
        self.assertNotEqual(forced["id"], first["id"])

        changed = good_context()
        changed["posture"] = {
            "range": {"score": 40.0, "confidence_percent": 75.0}
        }
        third = ve.run_campaign(self.store, self.campaign["id"], changed)
        self.assertFalse(third["cached"])
        self.assertNotEqual(third["input_hash"], first["input_hash"])
        self.assertEqual(third["result"]["outcome"], "fail")

    def test_failed_run_is_recorded_not_raised(self):
        context = good_context()
        context["rules"] = [{"rule_id": "BROKEN"}]  # invalid rule
        run = ve.run_campaign(self.store, self.campaign["id"], context)
        self.assertEqual(run["status"], "failed")
        self.assertIn("error", run["result"])
        self.assertTrue(run["result"]["failures"])
        # A failed run does not become the incremental cache source.
        retry = ve.run_campaign(
            self.store, self.campaign["id"], good_context()
        )
        self.assertFalse(retry["cached"])
        self.assertEqual(retry["status"], "completed")

    def test_unknown_campaign_raises(self):
        with self.assertRaises(ValueError):
            ve.run_campaign(self.store, 9999, good_context())
        with self.assertRaises(ValueError):
            ve.run_campaign(self.store, self.campaign["id"], "nope")

    def test_live_exercise_simulation_needs_approval(self):
        context = good_context()
        context["live_exercise"] = True
        run = ve.run_campaign(self.store, self.campaign["id"], context)
        self.assertEqual(run["status"], "failed")
        self.assertIn("instructor approval", run["result"]["error"])


class InterruptedRecoveryTests(unittest.TestCase):
    def test_running_run_recovered_on_store_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "soc.db"
            store = ve.CampaignStore(db_path)
            campaign = ve.create_campaign(
                store,
                {
                    "name": "Crash test",
                    "checks": ["no_blind_techniques"],
                    "instance_id": "PTI-01",
                },
                "instructor",
            )
            # Simulate a crash mid-run: a running row with no finish.
            connection = sqlite3.connect(db_path)
            connection.execute(
                "INSERT INTO validation_campaign_runs (campaign_id, "
                "started_at, status, input_hash) VALUES (?, ?, "
                "'running', 'abc')",
                (campaign["id"], "2026-01-01T09:00:00+00:00"),
            )
            connection.commit()
            connection.close()
            store.close()

            reopened = ve.CampaignStore(db_path)
            try:
                run = ve.latest_run(reopened, campaign["id"])
                self.assertEqual(run["status"], "interrupted")
                self.assertIn("interrupted", run["result"]["note"])
                # Explicit recovery is now a no-op.
                self.assertEqual(
                    ve.recover_interrupted(reopened)["recovered"], 0
                )
            finally:
                reopened.close()


class CompareStatesTests(unittest.TestCase):
    def test_comparison_diff_with_improvement_and_regression(self):
        before = good_context()
        after = good_context()
        after["coverage"] = {
            "summary": {
                "total": 10, "validated": 9, "configured": 1,
                "blind": 0, "telemetry_missing": 0,
                "validated_percent": 90.0,
                "configured_percent": 100.0,
            },
            "matrix": [
                {"technique": "T1110", "status": "validated"},
                {"technique": "T1136", "status": "validated"},
            ],
        }
        after["controls"] = [
            {"name": "networks_separate", "passed": True},
            {"name": "snapshot_required", "passed": False},
        ]
        after["posture"] = {
            "range": {"score": 88.0, "confidence_percent": 80.0}
        }
        after["gaps"] = []
        diff = ve.compare_validation_states(before, after)
        self.assertEqual(diff["coverage"]["status"], "compared")
        self.assertEqual(
            [row["technique"] for row in diff["coverage"]["gained"]],
            ["T1136"],
        )
        self.assertEqual(
            diff["controls"]["newly_failing"], ["snapshot_required"]
        )
        self.assertEqual(diff["controls"]["delta"]["fail"], 1)
        self.assertEqual(diff["posture"]["score_delta"], 6.0)
        self.assertEqual(diff["posture"]["confidence_delta"], 5.0)
        self.assertEqual(diff["gaps"]["total_delta"], -1)
        self.assertTrue(diff["summary"]["improved"])
        self.assertTrue(diff["summary"]["regressed"])
        self.assertEqual(diff["summary"]["unknown_sections"], [])

    def test_comparison_missing_sections_unknown(self):
        diff = ve.compare_validation_states(good_context(), {})
        for section in ("coverage", "controls", "posture", "gaps"):
            self.assertEqual(diff[section]["status"], "unknown")
        self.assertEqual(
            sorted(diff["summary"]["unknown_sections"]),
            ["controls", "coverage", "gaps", "posture"],
        )
        self.assertFalse(diff["summary"]["improved"])
        self.assertFalse(diff["summary"]["regressed"])

    def test_comparison_summary_only_coverage(self):
        before = {"coverage": {"summary": {
            "validated_percent": 50.0, "blind": 2,
        }}}
        after = {"coverage": {"summary": {
            "validated_percent": 40.0, "blind": 3,
        }}}
        diff = ve.compare_validation_states(before, after)
        self.assertEqual(
            diff["coverage"]["summary_delta"]["validated_percent"],
            -10.0,
        )
        self.assertTrue(diff["regressions"])


if __name__ == "__main__":
    unittest.main()
