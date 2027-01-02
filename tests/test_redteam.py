"""Red-team service tests: approval, scope, expiry, safety gates."""

import hashlib
import inspect
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import helpers  # noqa: F401
from soc import redteam
from soc.redteam import RedTeamService

NOW = datetime(2027, 1, 2, 9, 0, tzinfo=timezone.utc)
REGISTERED = [
    {"asset_id": "victim-1", "name": "Windows victim",
     "role": "victim"},
    {"asset_id": "victim-2", "name": "Linux victim",
     "role": "victim"},
    {"asset_id": "monitor-1", "name": "Monitor", "role": "monitor"},
]


def iso(moment):
    return moment.isoformat()


class RedTeamTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "platform.db"
        self.svc = RedTeamService(self.db_path)

    def tearDown(self):
        self.svc.close()
        self.tmp.cleanup()

    def target(self, asset_id="victim-1", name="Windows victim",
               **overrides):
        data = {
            "asset_id": asset_id, "name": name,
            "instructor_approved": True,
            "approved_by": "instructor-a",
            "scope_note": "Lab victim only, fictional accounts",
        }
        data.update(overrides)
        return self.svc.register_target(
            data, registered_assets=REGISTERED, now=NOW)

    def assessment(self, target=None, **overrides):
        target = target or self.svc.get_target("victim-1") or self.target()
        data = {
            "title": "January authentication assessment",
            "requested_by": "student-a",
            "target_ids": [target["target_id"]],
            "scenario_ids": ["RT-AUTH-01", "RT-ENDPOINT-01"],
            "scope_note": "Recorded telemetry review only",
            "expires_at": iso(NOW + timedelta(days=3)),
        }
        data.update(overrides)
        return self.svc.create_assessment(data, now=NOW)

    def approved(self, **overrides):
        record = self.assessment(**overrides)
        return self.svc.approve_assessment(
            record["assessment_id"], "instructor-a",
            "instructor", now=NOW)

    def running(self):
        record = self.approved()
        self.svc.record_snapshot(
            record["assessment_id"], "snap-2027-01-02-clean",
            "instructor-a", now=NOW)
        return self.svc.start_assessment(
            record["assessment_id"], "student-a", now=NOW)


class TargetTests(RedTeamTestCase):
    def test_register_from_registered_assets_only(self):
        target = self.target()
        self.assertTrue(target["instructor_approved"])
        self.assertEqual(target["label"], "Windows victim")
        self.assertEqual(self.svc.get_target("victim-1")["target_id"],
                         target["target_id"])
        self.assertEqual(len(self.svc.list_targets(
            approved_only=True)), 1)
        with self.assertRaises(ValueError):  # duplicate asset
            self.target()

    def test_unregistered_asset_refused(self):
        with self.assertRaises(ValueError):
            self.target(asset_id="unknown-1", name="Unknown")

    def test_registered_assets_argument_required(self):
        with self.assertRaises(ValueError):
            self.svc.register_target({
                "asset_id": "victim-1", "instructor_approved": True,
                "scope_note": "x"})

    def test_unapproved_flag_and_missing_scope_refused(self):
        with self.assertRaises(ValueError):
            self.target(instructor_approved=False)
        with self.assertRaises(ValueError):
            self.target(scope_note="  ")

    def test_name_must_match_registered_name(self):
        with self.assertRaises(ValueError):
            self.target(name="Some other machine")

    def test_monitor_role_never_a_target(self):
        with self.assertRaises(ValueError):
            self.target(asset_id="monitor-1", name="Monitor")

    def test_revoked_target_cannot_be_used(self):
        target = self.target()
        revoked = self.svc.revoke_target(
            target["target_id"], "instructor-a", "scope changed",
            now=NOW)
        self.assertFalse(revoked["instructor_approved"])
        with self.assertRaises(ValueError):
            self.assessment(target=target)
        with self.assertRaises(ValueError):
            self.svc.import_findings([{
                "title": "Weak password policy", "severity": "high",
                "asset_id": "victim-1", "source": "instructor"}],
                now=NOW)


class CatalogueTests(RedTeamTestCase):
    def test_advanced_catalogue_covers_twelve_areas(self):
        scenarios = self.svc.advanced_scenarios()
        self.assertEqual(len(scenarios), 12)
        areas = {s["area"] for s in scenarios}
        for expected in (
                "authentication", "web application",
                "operating system hardening",
                "identity and access management",
                "privilege misuse indicators",
                "lateral movement indicators",
                "ransomware-like behaviour", "data leakage",
                "network segmentation", "availability",
                "endpoint controls", "Active Directory controls"):
            self.assertIn(expected, areas)
        for scenario in scenarios:
            self.assertTrue(scenario["bounded"])
            self.assertTrue(scenario["benign"])
            self.assertIn("recorded", scenario["method"].lower()
                          + scenario["execution"].lower())
            self.assertIn("instructor approval",
                          scenario["required_approval"])
            self.assertTrue(scenario["cleanup_steps"])
            self.assertTrue(scenario["recovery_steps"])
            self.assertTrue(scenario["label"])

    def test_mitre_catalogue_reuses_detection_table(self):
        from soc.detection import MITRE_TECHNIQUES
        catalogue = self.svc.mitre_catalogue()
        self.assertEqual(len(catalogue), len(MITRE_TECHNIQUES))
        brute = next(e for e in catalogue
                     if e["technique_id"] == "T1110")
        self.assertEqual(brute["name"], "Brute Force")
        self.assertIn("RT-AUTH-01", brute["scenario_ids"])

    def test_reviewed_library_reuses_existing_catalogues(self):
        library = self.svc.reviewed_library()
        exercise_ids = [e["scenario_id"]
                        for e in library["exercises"]]
        self.assertIn("WIN-001", exercise_ids)
        self.assertTrue(library["autonomous_tests"])
        self.assertTrue(all(
            t["non_destructive"]
            for t in library["autonomous_tests"]))
        self.assertTrue(library["simulations"])
        self.assertEqual(len(library["advanced_scenarios"]), 12)

    def test_catalogue_copies_are_isolated(self):
        scenarios = self.svc.advanced_scenarios()
        scenarios[0]["title"] = "mutated"
        self.assertNotEqual(
            self.svc.advanced_scenarios()[0]["title"], "mutated")


class AssessmentTests(RedTeamTestCase):
    def test_create_draft_with_scope_hash_and_expiry(self):
        record = self.assessment()
        self.assertEqual(record["status"], "draft")
        self.assertIn("Draft", record["status_label"])
        self.assertEqual(len(record["scope_hash"]), 64)
        self.assertEqual(record["expires_at"],
                         iso(NOW + timedelta(days=3)))
        self.assertEqual(
            self.svc.list_assessments(status="draft")[0]
            ["assessment_id"], record["assessment_id"])
        with self.assertRaises(ValueError):
            self.svc.list_assessments(status="bogus")
        with self.assertRaises(ValueError):
            self.svc.get_assessment("RT-ASM-NOPE")

    def test_unapproved_or_unknown_target_refused(self):
        self.target()
        with self.assertRaises(ValueError):
            self.assessment(target={"target_id": "victim-2"})

    def test_unknown_scenario_refused(self):
        with self.assertRaises(ValueError):
            self.assessment(scenario_ids=["RT-NOPE-99"])

    def test_reviewed_library_scenario_accepted(self):
        record = self.assessment(scenario_ids=["WIN-001"])
        self.assertEqual(record["scenario_ids"], ["WIN-001"])

    def test_expiry_must_be_future_and_bounded(self):
        with self.assertRaises(ValueError):
            self.assessment(expires_at=iso(NOW - timedelta(days=1)))
        with self.assertRaises(ValueError):
            self.assessment(expires_at=iso(NOW + timedelta(days=90)))

    def test_approval_requires_different_instructor(self):
        record = self.assessment()
        with self.assertRaises(ValueError):  # self-approval
            self.svc.approve_assessment(
                record["assessment_id"], "Student-A",
                "instructor", now=NOW)
        with self.assertRaises(ValueError):  # wrong role
            self.svc.approve_assessment(
                record["assessment_id"], "instructor-a",
                "student", now=NOW)
        approved = self.svc.approve_assessment(
            record["assessment_id"], "instructor-a",
            "instructor", now=NOW)
        self.assertEqual(approved["status"], "approved")
        self.assertEqual(approved["approval"]["scope_hash"],
                         approved["scope_hash"])
        self.assertEqual(approved["approval"]["expires_at"],
                         approved["expires_at"])
        with self.assertRaises(ValueError):  # approve twice
            self.svc.approve_assessment(
                record["assessment_id"], "instructor-b",
                "faculty", now=NOW)
        actions = [a["action"] for a in
                   self.svc.audit_trail(record["assessment_id"])]
        self.assertIn("approval_refused", actions)
        self.assertIn("assessment_approved", actions)

    def test_expired_scope_cannot_be_approved_or_started(self):
        record = self.assessment()
        late = NOW + timedelta(days=4)
        with self.assertRaises(ValueError):
            self.svc.approve_assessment(
                record["assessment_id"], "instructor-a",
                "instructor", now=late)
        approved = self.approved()
        self.svc.record_snapshot(approved["assessment_id"],
                                 "snap-1", "instructor-a", now=NOW)
        with self.assertRaises(ValueError):
            self.svc.start_assessment(approved["assessment_id"],
                                      "student-a", now=late)

    def test_schedule_requires_approval_future_and_expiry(self):
        record = self.assessment()
        with self.assertRaises(ValueError):  # still draft
            self.svc.schedule_assessment(
                record["assessment_id"], iso(NOW + timedelta(hours=2)),
                "student-a", now=NOW)
        approved = self.svc.approve_assessment(
            record["assessment_id"], "instructor-a",
            "instructor", now=NOW)
        with self.assertRaises(ValueError):  # past
            self.svc.schedule_assessment(
                approved["assessment_id"],
                iso(NOW - timedelta(hours=1)), "student-a", now=NOW)
        with self.assertRaises(ValueError):  # after expiry
            self.svc.schedule_assessment(
                approved["assessment_id"],
                iso(NOW + timedelta(days=4)), "student-a", now=NOW)
        scheduled = self.svc.schedule_assessment(
            approved["assessment_id"], iso(NOW + timedelta(hours=2)),
            "student-a", now=NOW)
        self.assertEqual(scheduled["status"], "scheduled")

    def test_snapshot_required_before_running(self):
        approved = self.approved()
        with self.assertRaises(ValueError):
            self.svc.start_assessment(approved["assessment_id"],
                                      "student-a", now=NOW)
        self.svc.record_snapshot(approved["assessment_id"],
                                 "snap-clean-1", "instructor-a",
                                 now=NOW)
        running = self.svc.start_assessment(
            approved["assessment_id"], "student-a", now=NOW)
        self.assertEqual(running["status"], "running")
        completed = self.svc.complete_assessment(
            approved["assessment_id"], "student-a", now=NOW)
        self.assertEqual(completed["status"], "completed")
        with self.assertRaises(ValueError):
            self.svc.record_snapshot(approved["assessment_id"],
                                     "snap-late", "instructor-a",
                                     now=NOW)

    def test_revoked_target_blocks_start(self):
        approved = self.approved()
        self.svc.record_snapshot(approved["assessment_id"],
                                 "snap-1", "instructor-a", now=NOW)
        self.svc.revoke_target(approved["target_ids"][0],
                               "instructor-a", "withdrawn", now=NOW)
        with self.assertRaises(ValueError):
            self.svc.start_assessment(approved["assessment_id"],
                                      "student-a", now=NOW)

    def test_emergency_stop_stops_campaign_and_audits(self):
        running = self.running()
        test = self.svc.add_test(running["assessment_id"],
                                 "RT-AUTH-01",
                                 running["target_ids"][0],
                                 "student-a", now=NOW)
        stopped = self.svc.emergency_stop(
            running["assessment_id"], "instructor-a",
            "monitoring failed", now=NOW)
        self.assertEqual(stopped["status"], "stopped")
        self.assertEqual(stopped["emergency_stop"]["stopped_by"],
                         "instructor-a")
        self.assertEqual(stopped["emergency_stop"]["reason"],
                         "monitoring failed")
        self.assertEqual(self.svc.get_test(test["test_id"])["status"],
                         "stopped")
        actions = [a["action"] for a in
                   self.svc.audit_trail(running["assessment_id"])]
        self.assertIn("emergency_stop", actions)
        with self.assertRaises(ValueError):  # already stopped
            self.svc.emergency_stop(running["assessment_id"],
                                    "instructor-a", now=NOW)
        recovery = self.svc.record_recovery(
            running["assessment_id"],
            "Restored victim from snap-2027-01-02-clean",
            "instructor-a", snapshot_ref="snap-2027-01-02-clean",
            now=NOW)
        self.assertEqual(recovery["kind"], "recovery")
        progress = self.svc.campaign_progress(
            running["assessment_id"])
        self.assertTrue(progress["emergency_stopped"])
        self.assertEqual(progress["recovery_steps"], 1)

    def test_running_campaign_stopped_on_restart(self):
        running = self.running()
        self.svc.close()
        self.svc = RedTeamService(self.db_path)
        record = self.svc.get_assessment(running["assessment_id"])
        self.assertEqual(record["status"], "stopped")
        self.assertIn("interrupted", record)


class FindingTests(RedTeamTestCase):
    def finding(self, **overrides):
        data = {
            "title": "Weak password policy on victim",
            "severity": "high", "asset_id": "victim-1",
            "cve": "CVE-2026-12345",
            "source": "instructor configuration review",
            "status": "open",
        }
        data.update(overrides)
        return data

    def test_import_dedupe_and_filters(self):
        self.target()
        result = self.svc.import_findings(
            [self.finding(), self.finding(),
             self.finding(title="Endpoint agent not reporting",
                          severity="medium", cve=None)],
            actor="instructor-a", now=NOW)
        self.assertEqual(result["imported"], 2)
        self.assertEqual(result["duplicates"], 1)
        again = self.svc.import_findings([self.finding()], now=NOW)
        self.assertEqual(again["imported"], 0)
        self.assertEqual(again["duplicates"], 1)
        self.assertEqual(len(self.svc.list_findings(
            severity="high")), 1)
        self.assertEqual(len(self.svc.list_findings(
            asset_id="victim-1", status="open")), 2)
        finding = result["findings"][0]
        self.assertEqual(finding["cve"], "CVE-2026-12345")
        updated = self.svc.update_finding_status(
            finding["finding_id"], "remediated", "student-a",
            "policy fixed", now=NOW)
        self.assertEqual(updated["status_label"], "Remediated")

    def test_import_validation(self):
        self.target()
        for bad in (
                self.finding(severity="severe"),
                self.finding(cve="not-a-cve"),
                self.finding(status="ignored"),
                self.finding(source=""),
                self.finding(asset_id="victim-2"),  # not approved
                self.finding(title=""),
        ):
            with self.assertRaises(ValueError):
                self.svc.import_findings([bad], now=NOW)

    def test_no_scanning_or_command_fields_accepted(self):
        self.target()
        for field in ("command", "exploit", "payload", "scan",
                      "shell", "script"):
            with self.assertRaises(ValueError):
                self.svc.import_findings(
                    [self.finding(**{field: "anything"})], now=NOW)


class ConfigAssessmentTests(RedTeamTestCase):
    def test_checklist_results_and_summary(self):
        target = self.target()
        record = self.svc.record_config_assessment({
            "asset_id": "victim-1",
            "checks": [
                {"check_id": "CFG-AUTH-01", "result": "pass"},
                {"check_id": "CFG-OS-01", "result": "fail",
                 "note": "one patch behind"},
                {"title": "Custom lab check", "result": "unknown"},
            ],
            "recorded_by": "instructor-a",
        }, now=NOW)
        self.assertEqual(record["summary"],
                         {"pass": 1, "fail": 1, "unknown": 1})
        self.assertEqual(record["pass_rate"], 50.0)
        self.assertEqual(record["checks"][0]["title"],
                         "Account lockout after repeated "
                         "failures is enabled")
        self.assertEqual(len(self.svc.list_config_assessments(
            asset_id=target["target_id"])), 1)
        self.assertIsNotNone(
            self.svc.get_config_assessment(record["config_id"]))

    def test_checklist_validation_and_unapproved_target(self):
        with self.assertRaises(ValueError):
            self.svc.record_config_assessment({
                "asset_id": "victim-1",
                "checks": [{"check_id": "CFG-AUTH-01",
                            "result": "pass"}]}, now=NOW)
        self.target()
        with self.assertRaises(ValueError):
            self.svc.record_config_assessment({
                "asset_id": "victim-1",
                "checks": [{"check_id": "CFG-AUTH-01",
                            "result": "maybe"}]}, now=NOW)
        checklist = self.svc.config_checklist()
        self.assertTrue(all(c["results"] == ["pass", "fail",
                                             "unknown"]
                            for c in checklist))


class CampaignTests(RedTeamTestCase):
    def test_tests_scheduling_outcomes_and_progress(self):
        approved = self.approved()
        test = self.svc.add_test(approved["assessment_id"],
                                 "RT-AUTH-01",
                                 approved["target_ids"][0],
                                 "student-a", now=NOW)
        self.assertEqual(test["status"], "planned")
        with self.assertRaises(ValueError):  # outside scope
            self.svc.add_test(approved["assessment_id"],
                              "RT-WEB-01",
                              approved["target_ids"][0],
                              "student-a", now=NOW)
        with self.assertRaises(ValueError):  # past
            self.svc.schedule_test(
                test["test_id"], iso(NOW - timedelta(hours=1)),
                "student-a", now=NOW)
        with self.assertRaises(ValueError):  # after expiry
            self.svc.schedule_test(
                test["test_id"], iso(NOW + timedelta(days=4)),
                "student-a", now=NOW)
        scheduled = self.svc.schedule_test(
            test["test_id"], iso(NOW + timedelta(hours=1)),
            "student-a", now=NOW)
        self.assertEqual(scheduled["status"], "scheduled")
        with self.assertRaises(ValueError):  # not running yet
            self.svc.record_test_outcome(
                test["test_id"], "detected", "alert seen",
                "student-a", now=NOW)
        self.svc.record_snapshot(approved["assessment_id"],
                                 "snap-1", "instructor-a", now=NOW)
        self.svc.start_assessment(approved["assessment_id"],
                                  "student-a", now=NOW)
        outcome = self.svc.record_test_outcome(
            test["test_id"], "detected",
            "Repeated-failure alert raised", "student-a", now=NOW)
        self.assertEqual(outcome["status"], "completed")
        progress = self.svc.campaign_progress(
            approved["assessment_id"])
        self.assertEqual(progress["tests_total"], 1)
        self.assertEqual(progress["percent_complete"], 100.0)
        self.assertEqual(
            progress["tests_by_outcome"]["detected"], 1)
        self.assertTrue(progress["snapshot_recorded"])

    def test_schedule_test_requires_approved_assessment(self):
        record = self.assessment()
        test = self.svc.add_test(record["assessment_id"],
                                 "RT-AUTH-01",
                                 record["target_ids"][0],
                                 "student-a", now=NOW)
        with self.assertRaises(ValueError):
            self.svc.schedule_test(
                test["test_id"], iso(NOW + timedelta(hours=1)),
                "student-a", now=NOW)

    def test_evidence_hash_references(self):
        running = self.running()
        digest = hashlib.sha256(b"alert export").hexdigest()
        evidence = self.svc.add_evidence(
            running["assessment_id"],
            {"title": "Alert export", "sha256": digest,
             "collected_by": "student-a"}, now=NOW)
        self.assertEqual(evidence["sha256"], digest)
        from_content = self.svc.add_evidence(
            running["assessment_id"],
            {"title": "Notes", "content": "blue team notes"},
            now=NOW)
        self.assertEqual(
            from_content["sha256"],
            hashlib.sha256(b"blue team notes").hexdigest())
        self.assertNotIn("content", from_content)
        with self.assertRaises(ValueError):
            self.svc.add_evidence(
                running["assessment_id"],
                {"title": "Bad hash", "sha256": "xyz"}, now=NOW)
        with self.assertRaises(ValueError):
            self.svc.add_evidence(
                running["assessment_id"], {"title": "No hash"},
                now=NOW)
        self.assertEqual(
            len(self.svc.list_evidence(running["assessment_id"])),
            2)

    def test_report_dict_and_markdown(self):
        running = self.running()
        self.svc.import_findings([{
            "title": "Weak password policy", "severity": "high",
            "asset_id": "victim-1", "source": "instructor review",
            "assessment_id": running["assessment_id"]}],
            actor="instructor-a", now=NOW)
        report = self.svc.report(running["assessment_id"])
        self.assertEqual(report["findings_by_severity"]["high"], 1)
        self.assertEqual(report["progress"]["findings_open"], 1)
        self.assertTrue(report["limitations"])
        markdown = self.svc.report_markdown(
            running["assessment_id"])
        self.assertIn("# Red-team assessment:", markdown)
        self.assertIn("Weak password policy", markdown)
        self.assertIn("Scope hash", markdown)
        self.assertIn("executed nothing", markdown)


class RecommendationTests(RedTeamTestCase):
    def test_recommendations_come_only_from_catalogue(self):
        self.target()
        self.svc.import_findings([
            {"title": "Weak password policy, no MFA",
             "severity": "high", "asset_id": "victim-1",
             "source": "instructor review"},
            {"title": "Endpoint agent not reporting",
             "severity": "medium", "asset_id": "victim-1",
             "source": "instructor review"},
        ], now=NOW)
        result = self.svc.recommend()
        self.assertEqual(
            result["mode"],
            "interpretation_and_recommendation_only")
        scenario_ids = [r["scenario_id"]
                        for r in result["recommendations"]]
        self.assertIn("RT-AUTH-01", scenario_ids)
        self.assertIn("RT-ENDPOINT-01", scenario_ids)
        catalogue_ids = {s["scenario_id"] for s in
                         self.svc.advanced_scenarios()}
        self.assertTrue(set(scenario_ids) <= catalogue_ids)
        for recommendation in result["recommendations"]:
            self.assertIn("instructor approval",
                          recommendation["required_approval"])
            self.assertTrue(
                recommendation["defensive_next_steps"])

    def test_recommendation_output_has_no_commands(self):
        result = self.svc.recommend([{
            "title": "Ransomware backup gap", "severity": "critical",
            "asset_id": "victim-1", "source": "review"}])
        text = repr(result).lower()
        for banned in ("'command'", "'exploit'", "'payload'",
                       "'shell'", "subprocess", "os.system"):
            self.assertNotIn(banned, text)
        with self.assertRaises(ValueError):
            self.svc.recommend([{
                "title": "x", "severity": "high",
                "command": "do something"}])

    def test_module_has_no_execution_facility(self):
        source = inspect.getsource(redteam)
        for banned in ("subprocess", "os.system", "socket",
                       "urllib", "requests.", "eval(", "exec("):
            self.assertNotIn(banned, source)
        public = [name for name in dir(RedTeamService)
                  if not name.startswith("_")]
        for banned in ("scan", "exploit", "run_command", "shell",
                       "attack"):
            self.assertNotIn(banned, public)


class ConcurrencyTests(RedTeamTestCase):
    def test_concurrent_finding_imports(self):
        self.target()
        errors = []

        def worker(index):
            try:
                self.svc.import_findings([{
                    "title": f"Finding number {index}",
                    "severity": "low", "asset_id": "victim-1",
                    "source": "instructor review"}], now=NOW)
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,))
                   for i in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(len(self.svc.list_findings()), 16)


if __name__ == "__main__":
    unittest.main()
