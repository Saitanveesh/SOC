import copy
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from soc.experiment_engine import (
    DATA_ORIGINS,
    STATUSES,
    TRANSITIONS,
    ExperimentEngine,
    config_fingerprint,
)


def complete_config(**overrides):
    """A fictional, fully specified development-fixture experiment."""
    data = {
        "title": "Rule set comparison",
        "objective": "Compare detection latency between rule sets",
        "hypothesis": "Variant B alerts sooner than variant A",
        "data_origin": "development_fixture",
        "framework_config": {
            "design": "A/B",
            "baseline_variant": "A",
            "variants": [
                {"name": "A", "description": "current rules"},
                {"name": "B", "description": "candidate rules"},
            ],
        },
        "hardware_config": {"roles": ["monitor", "victim"],
                            "cpu_cores": 4, "ram_gb": 16},
        "os_version": "ExampleOS 1.2",
        "tool_versions": {"monitor-tool": "2.0.1",
                          "collector": "0.9"},
        "rule_versions": [{"rule_id": "rule-login", "version": "3"}],
        "initial_infrastructure_state": {"victim": "clean snapshot",
                                         "monitor": "idle"},
        "approved_scenario": {"scenario_id": "scenario-1",
                              "version": "1",
                              "approved_by": "instructor"},
        "independent_variables": [
            {"name": "rule_set", "values": ["A", "B"]}],
        "dependent_variables": ["detection_latency_s"],
        "expected_observations": ["An alert for the scenario event"],
        "limitations": ["Single victim role"],
        "clock_sync": {"source": "lab time server",
                       "uncertainty_ms": 25},
        "ground_truth_ref": "ground-truth-scenario-1",
    }
    data.update(overrides)
    return data


class ExperimentEngineTests(unittest.TestCase):
    def setUp(self):
        self.engine = ExperimentEngine()

    def tearDown(self):
        self.engine.close()

    def _create(self, **overrides):
        return self.engine.create_experiment(
            complete_config(**overrides), actor="researcher")

    def _running(self, **overrides):
        record = self._create(**overrides)
        self.engine.approve(record["id"], actor="instructor")
        return self.engine.start(
            record["id"], at="2027-01-02T10:00:00Z")

    # -- creation and labelling --------------------------------------
    def test_create_draft_with_all_fields_and_json(self):
        record = self._create()
        self.assertEqual(record["status"], "draft")
        self.assertEqual(record["version"], 1)
        self.assertIsNone(record["parent_version"])
        self.assertIsNone(record["parent_hash"])
        self.assertEqual(len(record["content_hash"]), 64)
        self.assertEqual(len(record["config_fingerprint"]), 64)
        self.assertEqual(record["experiment_id"], record["id"])
        self.assertEqual(record["framework_config"]["design"], "a_b")
        self.assertEqual(record["clock_sync_source"],
                         "lab time server")
        self.assertEqual(record["clock_sync_uncertainty_ms"], 25)
        self.assertEqual(record["ground_truth_ref"],
                         "ground-truth-scenario-1")
        self.assertIsNone(record["started_at"])
        self.assertIsNone(record["ended_at"])
        json.dumps(record)  # must be JSON-serializable
        self.assertEqual(
            self.engine.get_experiment(record["id"]), record)

    def test_data_origin_is_mandatory_and_validated(self):
        for bad in (None, "", "production", "synthetic", 3):
            data = complete_config()
            if bad is None:
                del data["data_origin"]
            else:
                data["data_origin"] = bad
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.engine.create_experiment(data)
        self.assertEqual(DATA_ORIGINS, ("lab", "development_fixture"))

    def test_fixture_is_never_labelled_lab(self):
        fixture = self._create()
        self.assertFalse(fixture["is_lab"])
        self.assertIn("not lab data", fixture["data_label"])
        lab = self._create(data_origin="lab")
        self.assertTrue(lab["is_lab"])
        self.assertIn("Lab data", lab["data_label"])
        # Relabelling in either direction is refused.
        with self.assertRaises(ValueError):
            self.engine.update_experiment(
                fixture["id"], {"data_origin": "lab"})
        with self.assertRaises(ValueError):
            self.engine.update_experiment(
                lab["id"], {"data_origin": "development_fixture"})
        with self.assertRaises(ValueError):
            self.engine.clone_experiment(
                fixture["id"], overrides={"data_origin": "lab"})
        clone = self.engine.clone_experiment(fixture["id"])
        self.assertEqual(clone["data_origin"], "development_fixture")
        self.assertFalse(clone["is_lab"])

    def test_caller_supplied_id_and_duplicates(self):
        record = self._create(id="exp-manual-1")
        self.assertEqual(record["id"], "exp-manual-1")
        with self.assertRaises(ValueError):
            self._create(id="exp-manual-1")
        with self.assertRaises(ValueError):
            self._create(id="bad id with spaces")
        with self.assertRaises(ValueError):
            self.engine.update_experiment(
                record["id"], {"id": "exp-other"})

    def test_unknown_and_missing_fields_rejected(self):
        with self.assertRaises(ValueError):
            self._create(surprise_field=1)
        with self.assertRaises(ValueError):
            self._create(objective="  ")
        with self.assertRaises(ValueError):
            self._create(hypothesis=None)
        with self.assertRaises(ValueError):
            self._create(status="approved")
        with self.assertRaises(ValueError):
            self._create(started_at="2027-01-02T10:00:00Z")
        with self.assertRaises(ValueError):
            self.engine.create_experiment("not an object")

    def test_ground_truth_is_reference_only(self):
        with self.assertRaises(ValueError):
            self._create(ground_truth={"events": ["secret"]})
        with self.assertRaises(ValueError):
            self._create(ground_truth_ref={"events": ["secret"]})
        record = self._create(ground_truth_ref=None)
        self.assertIsNone(record["ground_truth_ref"])
        # The alias stores only the identifier too.
        data = complete_config()
        del data["ground_truth_ref"]
        data["ground_truth_id"] = "gt-9"
        self.assertEqual(
            self.engine.create_experiment(data)["ground_truth_ref"],
            "gt-9")

    # -- validation of configuration pieces ---------------------------
    def test_framework_design_validation(self):
        ablation = self._create(framework_config={
            "design": "ablation",
            "ablated_components": ["correlation"],
            "variants": [{"name": "full"},
                         {"name": "no-correlation",
                          "ablated_components": ["correlation"]}],
        })
        self.assertEqual(
            ablation["framework_config"]["design"], "ablation")
        bad_configs = [
            {"design": "a_b", "variants": [{"name": "only"}]},
            {"design": "ablation",
             "variants": [{"name": "x"}, {"name": "y"}]},
            {"design": "sideways", "variants": []},
            {"design": "a_b",
             "variants": [{"name": "A"}, {"name": "A"}]},
            {"design": "a_b", "baseline_variant": "C",
             "variants": [{"name": "A"}, {"name": "B"}]},
        ]
        for config in bad_configs:
            with self.subTest(config=config), \
                    self.assertRaises(ValueError):
                self._create(framework_config=config)

    def test_version_and_variable_validation(self):
        with self.assertRaises(ValueError):
            self._create(rule_versions=["rule-login"])  # unversioned
        with self.assertRaises(ValueError):
            self._create(rule_versions=[
                {"rule_id": "r", "version": "1"},
                {"rule_id": "r", "version": "2"}])
        with self.assertRaises(ValueError):
            self._create(tool_versions={"tool": ""})
        with self.assertRaises(ValueError):
            self._create(independent_variables=["x", "x"])
        with self.assertRaises(ValueError):
            self._create(dependent_variables=[{"values": [1]}])
        # Dict forms normalise to the canonical shapes.
        record = self._create(
            tool_versions=[{"name": "tool", "version": 2}],
            rule_versions={"rule-login": "3"})
        self.assertEqual(record["tool_versions"], {"tool": "2"})
        self.assertEqual(record["rule_versions"],
                         [{"rule_id": "rule-login", "version": "3"}])

    def test_clock_sync_validation_and_flat_aliases(self):
        for bad in ({"source": "ntp", "uncertainty_ms": -1},
                    {"source": "ntp", "uncertainty_ms": True},
                    {"source": "", "uncertainty_ms": 5},
                    {"uncertainty_ms": 5},
                    {"source": "ntp"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self._create(clock_sync=bad)
        data = complete_config()
        del data["clock_sync"]
        data["clock_sync_source"] = "gps receiver"
        data["clock_sync_uncertainty_ms"] = 2.5
        record = self.engine.create_experiment(data)
        self.assertEqual(record["clock_sync"],
                         {"source": "gps receiver",
                          "uncertainty_ms": 2.5})

    def test_non_json_values_rejected(self):
        with self.assertRaises(ValueError):
            self._create(measurements=[{"value": float("nan")}])
        with self.assertRaises(ValueError):
            self._create(hardware_config={"cores": {1, 2}})
        with self.assertRaises(ValueError):
            self._create(measurements=["not an object"])

    # -- lifecycle -------------------------------------------------------
    def test_full_lifecycle(self):
        record = self._running()
        self.assertEqual(record["status"], "running")
        self.assertEqual(record["started_at"],
                         "2027-01-02T10:00:00+00:00")
        done = self.engine.complete(
            record["id"], at="2027-01-02T10:30:00Z",
            updates={
                "actual_observations": ["Alert raised"],
                "evidence_refs": ["evidence-1"],
                "measurements": [{"name": "detection_latency_s",
                                  "value": 42, "unit": "s"}],
            })
        self.assertEqual(done["status"], "completed")
        self.assertEqual(done["ended_at"],
                         "2027-01-02T10:30:00+00:00")
        self.assertEqual(done["version"], 4)
        self.assertEqual(
            [v["status"] for v in self.engine.history(record["id"])],
            ["draft", "approved", "running", "completed"])
        self.assertTrue(self.engine.verify(record["id"])["valid"])

    def test_invalid_transitions_rejected(self):
        draft = self._create()
        for target in ("running", "completed", "draft"):
            with self.subTest(target=target), \
                    self.assertRaises(ValueError):
                self.engine.transition(draft["id"], target)
        self.engine.approve(draft["id"])
        for target in ("draft", "approved", "completed"):
            with self.subTest(target=target), \
                    self.assertRaises(ValueError):
                self.engine.transition(draft["id"], target)
        self.engine.start(draft["id"])
        with self.assertRaises(ValueError):
            self.engine.transition(draft["id"], "approved")
        self.engine.complete(
            draft["id"],
            updates={"actual_observations": ["seen"],
                     "evidence_refs": ["ev-1"]})
        for target in STATUSES:
            with self.subTest(target=target), \
                    self.assertRaises(ValueError):
                self.engine.transition(
                    draft["id"], target, note="again")
        with self.assertRaises(ValueError):
            self.engine.transition(draft["id"], "exploded")
        self.assertEqual(set(TRANSITIONS), set(STATUSES))

    def test_approval_requires_complete_configuration(self):
        record = self.engine.create_experiment({
            "objective": "o", "hypothesis": "h",
            "data_origin": "lab"})
        with self.assertRaises(ValueError) as caught:
            self.engine.approve(record["id"])
        message = str(caught.exception)
        for missing in ("framework_config", "hardware_config",
                        "os_version", "tool_versions",
                        "rule_versions", "approved_scenario",
                        "independent_variables",
                        "dependent_variables",
                        "expected_observations", "clock_sync"):
            self.assertIn(missing, message)
        # Filling the gaps in draft makes approval possible.
        full = complete_config(data_origin="lab")
        del full["objective"], full["hypothesis"], full["data_origin"]
        self.engine.update_experiment(record["id"], full)
        self.assertEqual(
            self.engine.approve(record["id"])["status"], "approved")

    def test_completion_requires_observations_and_evidence(self):
        record = self._running()
        with self.assertRaises(ValueError):
            self.engine.complete(record["id"])
        with self.assertRaises(ValueError):
            self.engine.complete(
                record["id"],
                updates={"actual_observations": ["seen"]})
        done = self.engine.complete(
            record["id"], at="2027-01-02T10:30:00Z",
            updates={"actual_observations": ["seen"],
                     "evidence_refs": ["ev-1"]})
        self.assertEqual(done["status"], "completed")

    def test_abort_from_each_non_terminal_status(self):
        for reach in ("draft", "approved", "running"):
            record = self._create()
            if reach in ("approved", "running"):
                self.engine.approve(record["id"])
            if reach == "running":
                self.engine.start(
                    record["id"], at="2027-01-02T10:00:00Z")
            with self.assertRaises(ValueError):
                self.engine.abort(record["id"])  # reason required
            aborted = self.engine.abort(
                record["id"], reason="lab unavailable",
                at="2027-01-02T10:30:00Z")
            self.assertEqual(aborted["status"], "aborted")
            self.assertEqual(aborted["abort_reason"],
                             "lab unavailable")
            if reach == "running":
                self.assertIsNotNone(aborted["ended_at"])
            with self.assertRaises(ValueError):
                self.engine.transition(
                    record["id"], "running", note="retry")

    def test_end_before_start_rejected(self):
        record = self._running()
        with self.assertRaises(ValueError):
            self.engine.complete(
                record["id"], at="2027-01-02T09:00:00Z",
                updates={"actual_observations": ["seen"],
                         "evidence_refs": ["ev-1"]})
        self.assertEqual(
            self.engine.get_experiment(record["id"])["status"],
            "running")

    def test_configuration_locked_after_approval(self):
        record = self._create()
        changed = self.engine.update_experiment(
            record["id"], {"os_version": "ExampleOS 1.3"})
        self.assertEqual(changed["os_version"], "ExampleOS 1.3")
        self.engine.approve(record["id"])
        with self.assertRaises(ValueError):
            self.engine.update_experiment(
                record["id"], {"os_version": "ExampleOS 2.0"})
        # Re-stating the same value and recording results stay legal.
        same = self.engine.update_experiment(
            record["id"], {"os_version": "ExampleOS 1.3",
                           "limitations": ["noted"]})
        self.assertEqual(same["limitations"], ["noted"])

    # -- versioning, immutability, tamper detection ----------------------
    def test_every_update_is_a_new_immutable_version(self):
        record = self._create()
        v2 = self.engine.update_experiment(
            record["id"], {"title": "Renamed"}, actor="researcher",
            note="clearer title")
        v3 = self.engine.update_experiment(
            record["id"], {"limitations": ["Single victim role",
                                           "Short run"]})
        self.assertEqual((v2["version"], v3["version"]), (2, 3))
        self.assertEqual(v2["parent_version"], 1)
        self.assertEqual(v2["parent_hash"], record["content_hash"])
        self.assertEqual(v3["parent_hash"], v2["content_hash"])
        history = self.engine.history(record["id"])
        self.assertEqual([v["version"] for v in history], [1, 2, 3])
        self.assertEqual(history[0]["title"], "Rule set comparison")
        self.assertEqual(
            self.engine.get_experiment(record["id"], version=1),
            record)
        # Mutating a returned record cannot rewrite stored history.
        history[0]["objective"] = "tampered"
        record["objective"] = "tampered"
        self.assertNotEqual(
            self.engine.get_experiment(record["id"], version=1)
            ["objective"], "tampered")
        self.assertTrue(self.engine.verify(record["id"])["valid"])

    def test_expected_version_guard(self):
        record = self._create()
        self.engine.update_experiment(
            record["id"], {"title": "v2"}, expected_version=1)
        with self.assertRaises(ValueError):
            self.engine.update_experiment(
                record["id"], {"title": "stale"}, expected_version=1)

    def test_database_refuses_version_rewrites(self):
        record = self._create()
        with self.assertRaises(sqlite3.Error):
            with self.engine._db:
                self.engine._db.execute(
                    "UPDATE experiment_versions SET status='completed' "
                    "WHERE experiment_id=?", (record["id"],))
        with self.assertRaises(sqlite3.Error):
            with self.engine._db:
                self.engine._db.execute(
                    "DELETE FROM experiment_versions "
                    "WHERE experiment_id=?", (record["id"],))

    def test_verify_detects_tampered_content(self):
        record = self._running()
        self.assertTrue(self.engine.verify(record["id"])["valid"])
        # Simulate an attacker with raw database write access.
        db = self.engine._db
        db.execute("DROP TRIGGER experiment_versions_immutable_u")
        row = db.execute(
            "SELECT content_json FROM experiment_versions "
            "WHERE experiment_id=? AND version=1",
            (record["id"],)).fetchone()
        content = json.loads(row["content_json"])
        content["objective"] = "rewritten after the fact"
        with db:
            db.execute(
                "UPDATE experiment_versions SET content_json=? "
                "WHERE experiment_id=? AND version=1",
                (json.dumps(content, sort_keys=True), record["id"]))
        result = self.engine.verify(record["id"])
        self.assertFalse(result["valid"])
        self.assertEqual(result["checked_versions"], 3)
        self.assertTrue(any(
            f["version"] == 1 and "hash" in f["reason"]
            for f in result["failures"]))

    def test_verify_detects_deleted_version(self):
        record = self._running()
        db = self.engine._db
        db.execute("DROP TRIGGER experiment_versions_immutable_d")
        with db:
            db.execute(
                "DELETE FROM experiment_versions "
                "WHERE experiment_id=? AND version=2", (record["id"],))
        result = self.engine.verify(record["id"])
        self.assertFalse(result["valid"])
        self.assertTrue(result["failures"])

    # -- cloning and templates ----------------------------------------------
    def test_clone_repeats_configuration_and_resets_results(self):
        record = self._running()
        self.engine.complete(
            record["id"], at="2027-01-02T10:30:00Z",
            updates={"actual_observations": ["Alert raised"],
                     "evidence_refs": ["evidence-1"],
                     "measurements": [{"name": "latency", "value": 1}]})
        source = self.engine.get_experiment(record["id"])
        clone = self.engine.clone_experiment(record["id"])
        self.assertNotEqual(clone["id"], record["id"])
        self.assertEqual(clone["version"], 1)
        self.assertEqual(clone["status"], "draft")
        self.assertIsNone(clone["started_at"])
        self.assertIsNone(clone["ended_at"])
        self.assertEqual(clone["actual_observations"], [])
        self.assertEqual(clone["evidence_refs"], [])
        self.assertEqual(clone["measurements"], [])
        self.assertEqual(clone["config_fingerprint"],
                         source["config_fingerprint"])
        self.assertEqual(clone["cloned_from"]["experiment_id"],
                         record["id"])
        self.assertEqual(clone["cloned_from"]["version"],
                         source["version"])
        self.assertEqual(clone["cloned_from"]["content_hash"],
                         source["content_hash"])
        # The repeat can run the same lifecycle independently.
        self.engine.approve(clone["id"])
        self.assertEqual(
            self.engine.get_experiment(record["id"])["status"],
            "completed")

    def test_clone_with_config_override_changes_fingerprint(self):
        record = self._create()
        clone = self.engine.clone_experiment(
            record["id"], overrides={"os_version": "ExampleOS 2.0"})
        self.assertNotEqual(clone["config_fingerprint"],
                            record["config_fingerprint"])
        self.assertEqual(clone["os_version"], "ExampleOS 2.0")
        with self.assertRaises(ValueError):
            self.engine.clone_experiment(
                record["id"],
                overrides={"actual_observations": ["carried over"]})
        # Cloning a specific earlier version uses that configuration.
        self.engine.update_experiment(
            record["id"], {"os_version": "ExampleOS 1.3"})
        old = self.engine.clone_experiment(record["id"], version=1)
        self.assertEqual(old["os_version"], "ExampleOS 1.2")
        self.assertEqual(old["config_fingerprint"],
                         record["config_fingerprint"])

    def test_template_round_trip(self):
        record = self._create()
        template = self.engine.create_template(
            "rule-comparison", experiment_id=record["id"],
            actor="researcher")
        self.assertEqual(template["data_origin"],
                         "development_fixture")
        self.assertFalse(template["is_lab"])
        self.assertEqual(template["config_fingerprint"],
                         record["config_fingerprint"])
        self.assertEqual(template["source"]["experiment_id"],
                         record["id"])
        json.dumps(template)
        self.assertTrue(
            self.engine.verify_template(template["template_id"])
            ["valid"])
        first = self.engine.create_from_template(
            template["template_id"])
        second = self.engine.create_from_template(
            template["template_id"])
        self.assertNotEqual(first["id"], second["id"])
        for repeat in (first, second):
            self.assertEqual(repeat["status"], "draft")
            self.assertEqual(repeat["config_fingerprint"],
                             template["config_fingerprint"])
            self.assertEqual(repeat["cloned_from"]["template_id"],
                             template["template_id"])
        with self.assertRaises(ValueError):
            self.engine.create_from_template(
                template["template_id"],
                overrides={"data_origin": "lab"})
        with self.assertRaises(ValueError):
            self.engine.create_from_template("tpl-missing")

    def test_template_from_raw_config(self):
        template = self.engine.create_template(
            "raw", config=complete_config(data_origin="lab"))
        self.assertTrue(template["is_lab"])
        record = self.engine.create_from_template(
            template["template_id"])
        self.assertEqual(record["data_origin"], "lab")
        self.assertEqual(
            config_fingerprint(record), template["config_fingerprint"])
        with self.assertRaises(ValueError):
            self.engine.create_template("both",
                                        experiment_id=record["id"],
                                        config=complete_config())
        with self.assertRaises(ValueError):
            self.engine.create_template("neither")
        with self.assertRaises(ValueError):
            self.engine.create_template(
                "results", config=complete_config(
                    measurements=[{"name": "x", "value": 1}]))
        self.assertEqual(
            [t["name"] for t in self.engine.list_templates(
                data_origin="lab")], ["raw"])

    # -- queries and persistence ----------------------------------------------
    def test_list_filters_and_summary(self):
        fixture = self._create()
        lab = self._create(data_origin="lab")
        self.engine.approve(lab["id"])
        self.assertEqual(
            [r["id"] for r in self.engine.list_experiments(
                data_origin="lab")], [lab["id"]])
        self.assertEqual(
            [r["id"] for r in self.engine.list_experiments(
                status="draft")], [fixture["id"]])
        with self.assertRaises(ValueError):
            self.engine.list_experiments(status="exploded")
        summary = self.engine.summary()
        self.assertEqual(summary["total"], 2)
        self.assertEqual(summary["by_status"]["draft"], 1)
        self.assertEqual(summary["by_status"]["approved"], 1)
        self.assertEqual(
            summary["by_data_origin"],
            {"lab": 1, "development_fixture": 1})

    def test_unknown_experiment(self):
        self.assertIsNone(self.engine.get_experiment("exp-missing"))
        for call in (
                lambda: self.engine.history("exp-missing"),
                lambda: self.engine.verify("exp-missing"),
                lambda: self.engine.update_experiment(
                    "exp-missing", {"title": "x"}),
                lambda: self.engine.clone_experiment("exp-missing")):
            with self.assertRaises(ValueError):
                call()

    def test_sqlite_file_persistence(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "experiments.db"
            with ExperimentEngine(path) as engine:
                record = engine.create_experiment(complete_config())
                engine.approve(record["id"])
            with ExperimentEngine(path) as reopened:
                loaded = reopened.get_experiment(record["id"])
                self.assertEqual(loaded["status"], "approved")
                self.assertEqual(len(reopened.history(record["id"])), 2)
                self.assertTrue(reopened.verify(record["id"])["valid"])
                clone = reopened.clone_experiment(record["id"])
                self.assertEqual(clone["config_fingerprint"],
                                 loaded["config_fingerprint"])

    def test_records_are_independent_copies(self):
        data = complete_config()
        record = self.engine.create_experiment(data)
        data["hardware_config"]["cpu_cores"] = 99
        snapshot = copy.deepcopy(record)
        self.assertEqual(
            self.engine.get_experiment(record["id"]), snapshot)
        self.assertEqual(
            snapshot["hardware_config"]["cpu_cores"], 4)


if __name__ == "__main__":
    unittest.main()
