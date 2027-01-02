"""Blue-team workflow tests: queue, triage, hunts, remediation.

Covers approval separation, invalid transitions, hunt matching,
evidence custody, investigation aggregation and the incident
report. Privileged actions are workflow records only; nothing
here (or in the module) touches infrastructure.
"""

import hashlib
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    import helpers  # noqa: F401  (sets up sys.path)
except ModuleNotFoundError:  # run as tests.test_* from the repo root
    from tests import helpers  # noqa: F401
from soc.blueteam import (
    EXECUTION_NOTE,
    PRIVILEGED_ACTIONS,
    TRIAGE_STATES,
    BlueTeamService,
    condition_matches,
    endpoint_investigation,
    network_investigation,
    recommendations_for_category,
    report_markdown,
    run_conditions,
    validate_hunt_conditions,
)
from soc.platform import Platform
from soc.storage import EventStore

BASE = datetime(2027, 1, 1, 9, 0, tzinfo=timezone.utc)
CONTENT = b"synthetic blue-team evidence\n"
SHA = hashlib.sha256(CONTENT).hexdigest()


def incident(incident_id="INC-001", **overrides):
    record = {
        "kind": "incident",
        "incident_id": incident_id,
        "exercise_id": "EX-TEST-001",
        "instance_id": "PTI-01",
        "alert_id": "AL-001",
        "status": "open",
        "summary": "Repeated authentication failures on victim role",
        "created_at": BASE.isoformat(),
        "synthetic": True,
    }
    record.update(overrides)
    return record


def alert(alert_id="AL-001", **overrides):
    record = {
        "kind": "security_alert",
        "alert_id": alert_id,
        "exercise_id": "EX-TEST-001",
        "instance_id": "PTI-01",
        "timestamp": BASE.isoformat(),
        "title": "Repeated authentication failures",
        "severity": "high",
        "category": "authentication_failure",
        "evidence_event_ids": ["EVT-001", "EVT-002"],
        "status": "open",
        "source": "correlation",
        "synthetic": True,
    }
    record.update(overrides)
    return record


def endpoint(event_id, minutes, **overrides):
    record = {
        "kind": "endpoint_event",
        "event_id": event_id,
        "exercise_id": "EX-TEST-001",
        "instance_id": "PTI-01",
        "timestamp": (BASE + timedelta(minutes=minutes)).isoformat(),
        "role": "victim",
        "event_type": "authentication_failure",
        "summary": "Failed login on victim role",
        "severity": "medium",
        "source": "wazuh",
        "user": "student",
        "process_name": "sshd",
        "synthetic": True,
    }
    record.update(overrides)
    return record


def network(event_id, minutes, **overrides):
    record = {
        "kind": "network_event",
        "event_id": event_id,
        "exercise_id": "EX-TEST-001",
        "instance_id": "PTI-01",
        "timestamp": (BASE + timedelta(minutes=minutes)).isoformat(),
        "source_role": "attacker",
        "destination_role": "victim",
        "protocol": "tcp",
        "destination_port": 22,
        "summary": "Connection attempt to victim role",
        "severity": "medium",
        "source": "suricata",
        "synthetic": True,
    }
    record.update(overrides)
    return record


def sample_events():
    return [
        endpoint("EVT-001", 1),
        endpoint("EVT-002", 2, severity="high"),
        endpoint("EVT-003", 3, role="monitor", user="analyst",
                 process_name="browser", event_type="process_creation",
                 severity="low"),
        network("EVT-004", 1),
        network("EVT-005", 2, severity="high"),
        network("EVT-006", 4, destination_port=443, protocol="tcp",
                source_role="victim", destination_role="monitor"),
        alert(),
    ]


class BlueTeamTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "soc.db"
        self.now = BASE + timedelta(hours=2)
        self.service = BlueTeamService(
            self.db_path, clock=lambda: self.now)

    def tearDown(self):
        self.service.close()
        self.tmp.cleanup()

    def enqueue(self, **overrides):
        return self.service.enqueue_incident(
            incident(**overrides), alert(), actor="lead")

    def investigating_case(self):
        case = self.enqueue()
        self.service.assign(case["case_id"], "analyst-a", actor="lead")
        self.service.transition(
            case["case_id"], "triaging", actor="analyst-a")
        self.service.transition(
            case["case_id"], "investigating", actor="analyst-a")
        return case["case_id"]


class QueueTests(BlueTeamTestCase):
    def test_enqueue_uses_alert_severity_and_category(self):
        case = self.enqueue()
        self.assertEqual(case["triage_state"], "new")
        self.assertEqual(case["severity"], "high")
        self.assertEqual(case["category"], "authentication_failure")
        self.assertEqual(case["alert_ids"], ["AL-001"])
        self.assertEqual(case["incident_id"], "INC-001")
        self.assertTrue(case["synthetic"])
        self.assertIn("audit_entry", case)

    def test_enqueue_is_idempotent_by_incident(self):
        first = self.enqueue()
        second = self.enqueue()
        self.assertEqual(first["case_id"], second["case_id"])
        self.assertEqual(len(self.service.queue()), 1)

    def test_enqueue_without_severity_defaults_medium_with_reason(self):
        case = self.service.enqueue_incident(
            incident(), None, actor="lead")
        self.assertEqual(case["severity"], "medium")
        self.assertIn("medium until", case["severity_rationale"])

    def test_enqueue_requires_incident_or_alert_ref(self):
        with self.assertRaises(ValueError):
            self.service.enqueue_incident(
                {"summary": "no refs"}, None, actor="lead")

    def test_queue_priority_severity_age_ownership(self):
        old_critical = self.service.enqueue_incident(
            incident("INC-OLD", alert_id="AL-OLD",
                     created_at=(BASE - timedelta(days=3)).isoformat()),
            alert("AL-OLD", severity="critical"), actor="lead")
        self.service.enqueue_incident(
            incident("INC-NEW", alert_id="AL-NEW",
                     created_at=self.now.isoformat(),
                     assigned_to="analyst-a"),
            alert("AL-NEW", severity="low"), actor="lead")
        queue = self.service.queue(now=self.now)
        self.assertEqual(queue[0]["case_id"], old_critical["case_id"])
        self.assertEqual(queue[0]["priority"], "critical")
        self.assertGreater(queue[0]["age_hours"], 72)
        factors = " ".join(queue[0]["priority_factors"])
        self.assertIn("severity critical", factors)
        self.assertIn("nobody is assigned", factors)
        self.assertLess(queue[1]["priority_score"],
                        queue[0]["priority_score"])

    def test_queue_filters_and_closed_excluded(self):
        case_id = self.investigating_case()
        self.assertEqual(
            len(self.service.queue(state="investigating")), 1)
        self.assertEqual(
            len(self.service.queue(assigned_to="analyst-a")), 1)
        self.assertEqual(len(self.service.queue(severity="low")), 0)
        with self.assertRaises(ValueError):
            self.service.queue(state="bogus")
        self.assertEqual(self.service.get_case("INC-001")["case_id"],
                         case_id)
        self.assertIsNone(self.service.get_case("BT-CASE-MISSING"))

    def test_link_additional_alert_ref(self):
        case = self.enqueue()
        linked = self.service.link_alert(
            case["case_id"], "AL-002", actor="analyst-a")
        self.assertEqual(linked["alert_ids"], ["AL-001", "AL-002"])
        with self.assertRaisesRegex(ValueError, "already linked"):
            self.service.link_alert(
                case["case_id"], "AL-002", actor="analyst-a")

    def test_sync_queue_counts_created_and_existing(self):
        incidents = [incident(), incident("INC-002", alert_id="AL-002")]
        alerts = [alert(), alert("AL-002", severity="low")]
        first = self.service.sync_queue(incidents, alerts, actor="lead")
        self.assertEqual(first["created_count"], 2)
        second = self.service.sync_queue(incidents, alerts, actor="lead")
        self.assertEqual(second["created_count"], 0)
        self.assertEqual(second["existing_count"], 2)

    def test_sync_from_injected_store(self):
        store = EventStore(self.db_path)
        try:
            store.insert_many([alert(), endpoint("EVT-001", 1)])
            store.create_incident(
                incident_id="INC-001", exercise_id="EX-TEST-001",
                instance_id="PTI-01", alert_id="AL-001",
                summary="Repeated authentication failures",
                synthetic=True)
            service = BlueTeamService(
                self.db_path, event_store=store,
                clock=lambda: self.now)
            try:
                result = service.sync_queue(actor="lead")
                self.assertEqual(result["created_count"], 1)
                case = result["created"][0]
                self.assertEqual(case["severity"], "high")
                investigation = service.investigation(case["case_id"])
                self.assertEqual(investigation["supplied_events"], 2)
                self.assertEqual(
                    investigation["endpoint"]["total_events"], 1)
            finally:
                service.close()
        finally:
            store.close()


class TriageTests(BlueTeamTestCase):
    def test_full_lifecycle_with_gates(self):
        case = self.enqueue()
        case_id = case["case_id"]
        # Invalid jumps are refused with the allowed states named.
        with self.assertRaisesRegex(ValueError, "cannot move"):
            self.service.transition(
                case_id, "investigating", actor="analyst-a")
        with self.assertRaisesRegex(ValueError, "cannot move"):
            self.service.transition(
                case_id, "closed", actor="analyst-a", note="done")
        self.service.transition(case_id, "triaging", actor="analyst-a")
        # Investigating needs an owner.
        with self.assertRaisesRegex(ValueError, "assign an analyst"):
            self.service.transition(
                case_id, "investigating", actor="analyst-a")
        self.service.assign(case_id, "analyst-a", actor="lead")
        self.service.transition(
            case_id, "investigating", actor="analyst-a")
        # Containment needs a note.
        with self.assertRaisesRegex(ValueError, "containment note"):
            self.service.transition(
                case_id, "contained", actor="analyst-a")
        self.service.transition(
            case_id, "contained", actor="analyst-a",
            note="Account locked through approved record.")
        # Recovery summary must be recorded first.
        with self.assertRaisesRegex(ValueError, "recovery summary"):
            self.service.transition(
                case_id, "recovered", actor="analyst-a")
        with self.assertRaisesRegex(ValueError, "cannot move"):
            self.service.transition(
                case_id, "closed", actor="analyst-a", note="done")
        self.service.record_recovery(
            case_id, summary="Service restored and watched.",
            actor="analyst-a")
        self.service.transition(case_id, "recovered", actor="analyst-a")
        with self.assertRaisesRegex(ValueError, "closure note"):
            self.service.transition(case_id, "closed", actor="lead")
        closed = self.service.transition(
            case_id, "closed", actor="lead",
            note="Recovered, retested, exercise complete.")
        self.assertEqual(closed["triage_state"], "closed")
        self.assertTrue(closed["closed_at"])
        # Closed is final and leaves the default queue.
        with self.assertRaisesRegex(ValueError, "closed is final"):
            self.service.transition(
                case_id, "investigating", actor="analyst-a")
        self.assertEqual(self.service.queue(), [])
        self.assertEqual(
            len(self.service.queue(include_closed=True)), 1)
        with self.assertRaisesRegex(ValueError, "is closed"):
            self.service.assign(case_id, "analyst-b", actor="lead")

    def test_same_state_and_unknown_state_rejected(self):
        case = self.enqueue()
        with self.assertRaisesRegex(ValueError, "already new"):
            self.service.transition(
                case["case_id"], "new", actor="analyst-a")
        with self.assertRaises(ValueError):
            self.service.transition(
                case["case_id"], "bogus", actor="analyst-a")
        self.assertIn("new", TRIAGE_STATES)

    def test_unassign_only_before_investigation(self):
        case_id = self.investigating_case()
        with self.assertRaisesRegex(ValueError, "must stay assigned"):
            self.service.assign(case_id, "", actor="lead")
        reassigned = self.service.assign(
            case_id, "analyst-b", actor="lead")
        self.assertEqual(reassigned["assigned_to"], "analyst-b")

    def test_severity_assessment_requires_rationale(self):
        case = self.enqueue()
        with self.assertRaises(ValueError):
            self.service.assess_severity(
                case["case_id"], "critical", rationale="",
                actor="analyst-a")
        assessed = self.service.assess_severity(
            case["case_id"], "critical",
            rationale="Successful login after failures.",
            actor="analyst-a")
        self.assertEqual(assessed["severity"], "critical")
        self.assertEqual(assessed["severity_assessed_by"], "analyst-a")
        with self.assertRaises(ValueError):
            self.service.assess_severity(
                case["case_id"], "severe", rationale="x",
                actor="analyst-a")

    def test_root_cause_basis_and_confirmed_needs_hashed_evidence(self):
        case_id = self.investigating_case()
        with self.assertRaisesRegex(ValueError, "confirmed root cause"):
            self.service.record_root_cause(
                case_id, root_cause="Weak password",
                basis="confirmed", actor="analyst-a")
        suspected = self.service.record_root_cause(
            case_id, root_cause="Weak password guessed",
            basis="suspected", actor="analyst-a",
            impact="One exercise account used by attacker role",
            impact_basis="unverified")
        self.assertEqual(suspected["root_cause_basis"], "suspected")
        self.assertEqual(suspected["impact_basis"], "unverified")
        self.service.link_evidence(
            case_id,
            {"evidence_id": "EVD-001", "name": "auth.log",
             "sha256": SHA},
            actor="analyst-a")
        confirmed = self.service.record_root_cause(
            case_id, root_cause="Weak password guessed",
            basis="confirmed", actor="analyst-a")
        self.assertEqual(confirmed["root_cause_basis"], "confirmed")
        with self.assertRaises(ValueError):
            self.service.record_root_cause(
                case_id, root_cause="x", basis="certain",
                actor="analyst-a")

    def test_recovery_only_when_contained(self):
        case_id = self.investigating_case()
        with self.assertRaisesRegex(ValueError, "contained"):
            self.service.record_recovery(
                case_id, summary="Restored.", actor="analyst-a")


class EvidenceTests(BlueTeamTestCase):
    def test_link_and_custody_verification(self):
        case_id = self.investigating_case()
        reference = self.service.link_evidence(
            case_id,
            {"evidence_id": "EVD-001", "name": "auth.log",
             "sha256": SHA.upper()},
            actor="analyst-a", custody_note="Collected from victim role")
        self.assertEqual(reference["sha256"], SHA)
        self.assertEqual(reference["custody_status"], "registered")
        with self.assertRaisesRegex(ValueError, "already linked"):
            self.service.link_evidence(
                case_id, {"evidence_id": "EVD-001", "sha256": SHA},
                actor="analyst-a")
        verified = self.service.record_custody(
            case_id, "EVD-001", actor="analyst-b", action="verified",
            verified_sha256=SHA)
        self.assertEqual(verified["custody_status"], "verified")
        history = self.service.custody_history(case_id)
        self.assertEqual([h["action"] for h in history],
                         ["linked", "verified"])

    def test_hash_mismatch_recorded_then_raised(self):
        case_id = self.investigating_case()
        self.service.link_evidence(
            case_id, {"evidence_id": "EVD-001", "sha256": SHA},
            actor="analyst-a")
        wrong = hashlib.sha256(b"different").hexdigest()
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.service.record_custody(
                case_id, "EVD-001", actor="analyst-b",
                action="verified", verified_sha256=wrong)
        reference = self.service.evidence_refs(case_id)[0]
        self.assertEqual(reference["custody_status"], "verify_failed")
        self.assertEqual(
            self.service.custody_history(case_id)[-1]["action"],
            "verify_failed")

    def test_reference_without_hash_is_flagged(self):
        case_id = self.investigating_case()
        reference = self.service.link_evidence(
            case_id, "EVD-UNKNOWN", actor="analyst-a")
        self.assertEqual(reference["custody_status"], "hash_missing")
        self.assertFalse(reference["hash_recorded"])
        with self.assertRaisesRegex(ValueError, "no registered hash"):
            self.service.record_custody(
                case_id, "EVD-UNKNOWN", actor="analyst-a",
                action="verified", verified_sha256=SHA)
        with self.assertRaises(ValueError):
            self.service.link_evidence(
                case_id, {"evidence_id": "EVD-002", "sha256": "xyz"},
                actor="analyst-a")

    def test_link_resolves_against_injected_platform(self):
        platform = Platform(self.db_path)
        try:
            platform.register_evidence({
                "evidence_id": "EVD-001",
                "instance_id": "PTI-01",
                "exercise_id": "EX-TEST-001",
                "name": "auth.log",
                "sha256": SHA,
                "registered_by": "analyst-a",
                "synthetic": True,
            })
            service = BlueTeamService(
                self.db_path, platform=platform,
                clock=lambda: self.now)
            try:
                case = service.enqueue_incident(
                    incident(), alert(), actor="lead")
                reference = service.link_evidence(
                    case["case_id"], "EVD-001", actor="analyst-a")
                self.assertEqual(reference["sha256"], SHA)
                self.assertEqual(reference["name"], "auth.log")
            finally:
                service.close()
        finally:
            platform.close()


class InvestigationTests(BlueTeamTestCase):
    def test_endpoint_aggregation_and_filters(self):
        view = endpoint_investigation(sample_events())
        self.assertEqual(view["total_events"], 3)
        self.assertEqual(view["alert_count"], 1)
        self.assertEqual(view["by_role"]["victim"], 2)
        self.assertEqual(view["by_process"]["sshd"], 2)
        self.assertEqual(view["by_user"]["student"], 2)
        self.assertEqual(view["high_or_critical"], 1)
        filtered = endpoint_investigation(
            sample_events(), role="victim", process_name="SSHD")
        self.assertEqual(filtered["total_events"], 2)

    def test_network_flows(self):
        view = network_investigation(sample_events())
        self.assertEqual(view["total_events"], 3)
        self.assertEqual(view["flow_count"], 2)
        top = view["flows"][0]
        self.assertEqual(top["count"], 2)
        self.assertEqual(top["source_role"], "attacker")
        self.assertEqual(top["destination_port"], 22)
        self.assertEqual(top["event_ids"], ["EVT-004", "EVT-005"])
        filtered = network_investigation(
            sample_events(), destination_port=443)
        self.assertEqual(filtered["total_events"], 1)
        with self.assertRaises(ValueError):
            network_investigation(sample_events(), destination_port=99999)

    def test_case_investigation_and_timeline(self):
        case_id = self.investigating_case()
        self.service.add_note(
            case_id, actor="analyst-a",
            note="Checked victim role logs.")
        investigation = self.service.investigation(
            case_id, sample_events())
        self.assertEqual(investigation["supplied_events"], 7)
        self.assertEqual(len(investigation["case_alerts"]), 1)
        self.assertEqual(investigation["other_alert_count"], 0)
        self.assertEqual(
            investigation["by_category"]["authentication_failure"], 3)
        timeline = self.service.case_timeline(case_id, sample_events())
        types = {entry["type"] for entry in timeline["entries"]}
        self.assertTrue({"case", "event", "alert"} <= types)
        stamps = [e["timestamp"] for e in timeline["entries"]
                  if e["timestamp"]]
        self.assertEqual(stamps, sorted(stamps))
        with self.assertRaises(ValueError):
            self.service.investigation(case_id, ["not-a-record"])


class HuntTests(BlueTeamTestCase):
    def test_condition_operators(self):
        event = endpoint("EVT-001", 1, severity="high")
        cases = [
            ({"field": "role", "operator": "eq", "value": "VICTIM"}, True),
            ({"field": "role", "operator": "ne", "value": "monitor"}, True),
            ({"field": "process_name", "operator": "contains",
              "value": "ssh"}, True),
            ({"field": "summary", "operator": "startswith",
              "value": "failed"}, True),
            ({"field": "summary", "operator": "endswith",
              "value": "role"}, True),
            ({"field": "severity", "operator": "gte",
              "value": "medium"}, True),
            ({"field": "severity", "operator": "lt",
              "value": "medium"}, False),
            ({"field": "role", "operator": "in",
              "value": ["monitor", "victim"]}, True),
            ({"field": "user", "operator": "exists"}, True),
            ({"field": "sha256", "operator": "not_exists"}, True),
            # Missing field is unknown, not "not equal".
            ({"field": "sha256", "operator": "ne", "value": "x"}, False),
            ({"field": "timestamp", "operator": "gt",
              "value": BASE.isoformat()}, True),
        ]
        for condition, expected in cases:
            normalized = validate_hunt_conditions([condition])[0]
            self.assertEqual(
                condition_matches(normalized, event), expected, condition)
        port = network("EVT-004", 1)
        normalized = validate_hunt_conditions(
            [{"field": "destination_port", "operator": "eq",
              "value": "22"}])[0]
        self.assertTrue(condition_matches(normalized, port))

    def test_hunt_validation_rejects_code_and_unknown_fields(self):
        for conditions in (
            [],
            [{"field": "password", "operator": "eq", "value": "x"}],
            [{"field": "role", "operator": "regex", "value": ".*"}],
            [{"field": "role", "operator": "eq",
              "value": {"nested": True}}],
            [{"field": "role", "operator": "in", "value": "victim"}],
            [{"field": "role", "operator": "contains", "value": 3}],
            ["role == 'victim'"],
        ):
            with self.assertRaises(ValueError, msg=str(conditions)):
                validate_hunt_conditions(conditions)
        with self.assertRaises(ValueError):
            validate_hunt_conditions(
                [{"field": "role", "operator": "eq", "value": "victim"}],
                match_mode="xor")

    def test_saved_hunt_run_all_and_any(self):
        hunt = self.service.create_hunt(
            {
                "name": "Victim auth failures",
                "description": "High severity auth activity on victim",
                "conditions": [
                    {"field": "role", "operator": "eq",
                     "value": "victim"},
                    {"field": "severity", "operator": "gte",
                     "value": "high"},
                ],
                "match_mode": "all",
            },
            actor="analyst-a")
        result = self.service.run_hunt(
            hunt["hunt_id"], sample_events())
        self.assertEqual(result["match_count"], 1)
        self.assertEqual(result["matches"][0]["event_id"], "EVT-002")
        self.assertEqual(result["hunt"]["last_match_count"], 1)
        any_result = run_conditions(
            [
                {"field": "destination_port", "operator": "eq",
                 "value": 443},
                {"field": "process_name", "operator": "eq",
                 "value": "browser"},
            ],
            sample_events(), match_mode="any")
        self.assertEqual(any_result["match_count"], 2)
        self.assertEqual(len(self.service.list_hunts()), 1)
        self.assertTrue(
            self.service.delete_hunt(hunt["hunt_id"], actor="lead"))
        with self.assertRaises(ValueError):
            self.service.run_hunt(hunt["hunt_id"], sample_events())


class RemediationTests(BlueTeamTestCase):
    def propose(self, case_id, **overrides):
        data = {
            "title": "Secure the targeted account",
            "category": "authentication_failure",
            "description": "Reset password and revoke sessions.",
            "privileged_action": "account_security_action",
            "rollback_plan": "Restore previous account state.",
            "recovery_plan": "Re-issue exercise credentials.",
        }
        data.update(overrides)
        return self.service.propose_remediation(
            case_id, data, proposed_by="analyst-a")

    def test_approval_separation_and_privileged_workflow(self):
        case_id = self.investigating_case()
        record = self.propose(case_id)
        self.assertEqual(record["status"], "proposed")
        self.assertTrue(record["privileged"])
        self.assertEqual(record["execution"], EXECUTION_NOTE)
        self.assertIn("workflow record only",
                      record["authorization_note"])
        remediation_id = record["remediation_id"]
        # Self-approval is refused, case-insensitively.
        with self.assertRaisesRegex(ValueError, "different person"):
            self.service.approve_remediation(
                remediation_id, approver="Analyst-A")
        # Cannot apply before approval.
        with self.assertRaisesRegex(ValueError, "must be approved"):
            self.service.record_applied(
                remediation_id, actor="analyst-b", note="Done.")
        approved = self.service.approve_remediation(
            remediation_id, approver="lead", note="Approved for lab.")
        self.assertEqual(approved["status"], "approved")
        with self.assertRaisesRegex(ValueError, "only a proposed"):
            self.service.approve_remediation(
                remediation_id, approver="faculty")
        # Privileged: approver cannot also record application.
        with self.assertRaisesRegex(ValueError, "different from"):
            self.service.record_applied(
                remediation_id, actor="lead", note="Done by hand.")
        applied = self.service.record_applied(
            remediation_id, actor="analyst-a",
            note="Password reset through account process.")
        self.assertEqual(applied["status"], "applied")
        # Verifier must differ from the person who applied it.
        with self.assertRaisesRegex(ValueError, "different person"):
            self.service.verify_remediation(
                remediation_id, verifier="analyst-a",
                result="passed", note="Checked.")
        verified = self.service.verify_remediation(
            remediation_id, verifier="analyst-b", result="passed",
            note="Old password rejected, new login works.")
        self.assertEqual(verified["status"], "verified")

    def test_reject_and_failed_verification_reapply(self):
        case_id = self.investigating_case()
        rejected = self.propose(case_id, title="Risky change",
                                privileged_action=None)
        with self.assertRaisesRegex(ValueError, "different person"):
            self.service.reject_remediation(
                rejected["remediation_id"], approver="analyst-a")
        outcome = self.service.reject_remediation(
            rejected["remediation_id"], approver="lead",
            note="Too broad for the exercise.")
        self.assertEqual(outcome["status"], "rejected")
        with self.assertRaisesRegex(ValueError, "must be approved"):
            self.service.record_applied(
                rejected["remediation_id"], actor="analyst-b",
                note="Done.")

        record = self.propose(case_id, privileged_action=None)
        remediation_id = record["remediation_id"]
        self.service.approve_remediation(
            remediation_id, approver="lead")
        self.service.record_applied(
            remediation_id, actor="analyst-a", note="Applied by hand.")
        failed = self.service.verify_remediation(
            remediation_id, verifier="analyst-b", result="failed",
            note="Finding still reproduces.")
        self.assertEqual(failed["status"], "verification_failed")
        # Re-apply under the same approval, then verify.
        self.service.record_applied(
            remediation_id, actor="analyst-a",
            note="Second attempt applied by hand.")
        verified = self.service.verify_remediation(
            remediation_id, verifier="analyst-b", result="passed",
            note="Finding no longer reproduces.")
        self.assertEqual(verified["status"], "verified")

    def test_privileged_action_whitelist_and_execution_guard(self):
        case_id = self.investigating_case()
        for action in PRIVILEGED_ACTIONS:
            record = self.propose(
                case_id, title=f"Request {action}",
                privileged_action=action)
            self.assertEqual(record["privileged_action"], action)
        with self.assertRaises(ValueError):
            self.propose(case_id, privileged_action="wipe_disk")
        with self.assertRaisesRegex(ValueError, "autonomous"):
            self.propose(case_id, execution="automatic")

    def test_open_remediation_blocks_closure(self):
        case_id = self.investigating_case()
        record = self.propose(case_id)
        self.service.transition(
            case_id, "contained", actor="analyst-a",
            note="Account locked.")
        self.service.record_recovery(
            case_id, summary="Service restored.", actor="analyst-a")
        self.service.transition(case_id, "recovered", actor="analyst-a")
        with self.assertRaisesRegex(ValueError, "still open"):
            self.service.transition(
                case_id, "closed", actor="lead", note="Done.")
        self.service.reject_remediation(
            record["remediation_id"], approver="lead",
            note="Handled by containment instead.")
        closed = self.service.transition(
            case_id, "closed", actor="lead", note="Done.")
        self.assertEqual(closed["triage_state"], "closed")

    def test_retest_and_failed_retest_reopens_recovered_case(self):
        case_id = self.investigating_case()
        record = self.propose(case_id, privileged_action=None)
        remediation_id = record["remediation_id"]
        with self.assertRaisesRegex(ValueError, "retest follows"):
            self.service.record_retest(
                case_id, title="Replay benign check",
                result="passed", actor="analyst-b",
                remediation_id=remediation_id)
        self.service.approve_remediation(
            remediation_id, approver="lead")
        self.service.record_applied(
            remediation_id, actor="analyst-a", note="Applied by hand.")
        self.service.verify_remediation(
            remediation_id, verifier="analyst-b", result="passed",
            note="Checked.")
        self.service.transition(
            case_id, "contained", actor="analyst-a",
            note="Account locked.")
        self.service.record_recovery(
            case_id, summary="Service restored.", actor="analyst-a")
        self.service.transition(case_id, "recovered", actor="analyst-a")
        passed = self.service.record_retest(
            case_id, title="Replay benign auth check",
            result="passed", actor="analyst-b",
            note="Alert fired and login blocked.",
            remediation_id=remediation_id,
            evidence_refs=["EVD-001"])
        self.assertFalse(passed["case_reopened"])
        failed = self.service.record_retest(
            case_id, title="Second replay", result="failed",
            actor="analyst-b", note="Old password worked again.",
            remediation_id=remediation_id)
        self.assertTrue(failed["case_reopened"])
        case = self.service.get_case(case_id)
        self.assertEqual(case["triage_state"], "investigating")
        self.assertEqual(case["recovery_status"], "failed")
        self.assertEqual(len(self.service.list_retests(case_id)), 2)


class RecommendationAndReportTests(BlueTeamTestCase):
    def test_recommendations_by_category(self):
        auth = recommendations_for_category(
            "authentication_failure", severity="high",
            evidence_refs=["AL-001"])
        self.assertEqual(
            auth[0]["privileged_action"], "account_security_action")
        self.assertTrue(all(r["approval_required"] for r in auth))
        self.assertTrue(
            all(r["execution"] == EXECUTION_NOTE for r in auth))
        network_recs = recommendations_for_category("dns_query")
        self.assertEqual(
            network_recs[0]["privileged_action"],
            "firewall_policy_change")
        generic = recommendations_for_category("something_new")
        self.assertIn("generic rule", generic[0]["basis"])

    def test_case_recommendations_feed_proposal(self):
        case_id = self.investigating_case()
        recommendations = self.service.defensive_recommendations(
            case_id, events=sample_events())
        titles = [r["title"] for r in recommendations]
        self.assertIn("Review and secure the targeted accounts", titles)
        record = self.service.propose_remediation(
            case_id, recommendations[0], proposed_by="analyst-a")
        self.assertEqual(
            record["privileged_action"], "account_security_action")
        self.assertTrue(record["rollback_plan"])
        with self.assertRaises(ValueError):
            self.service.defensive_recommendations()

    def test_incident_report_dict_and_markdown(self):
        case_id = self.investigating_case()
        self.service.link_evidence(
            case_id,
            {"evidence_id": "EVD-001", "name": "auth.log | raw",
             "sha256": SHA},
            actor="analyst-a")
        self.service.record_root_cause(
            case_id, root_cause="Weak password guessed",
            basis="confirmed", actor="analyst-a",
            impact="One exercise account used", impact_basis="suspected")
        record = self.service.propose_remediation(
            case_id,
            self.service.defensive_recommendations(case_id)[0],
            proposed_by="analyst-a")
        remediation_id = record["remediation_id"]
        self.service.approve_remediation(
            remediation_id, approver="lead")
        self.service.record_applied(
            remediation_id, actor="analyst-a",
            note="Reset through account process.")
        self.service.verify_remediation(
            remediation_id, verifier="analyst-b", result="passed",
            note="Old password rejected.")
        self.service.record_retest(
            case_id, title="Replay benign auth check",
            result="passed", actor="analyst-b",
            remediation_id=remediation_id)
        report = self.service.incident_report(case_id, sample_events())
        self.assertEqual(report["summary"]["evidence_items"], 1)
        self.assertEqual(report["summary"]["remediations_verified"], 1)
        self.assertEqual(report["summary"]["retests_passed"], 1)
        self.assertEqual(report["root_cause"]["basis"], "confirmed")
        self.assertEqual(len(report["privileged_actions"]), 1)
        self.assertEqual(
            report["investigation"]["endpoint"]["total_events"], 3)
        self.assertTrue(report["timeline"])
        self.assertTrue(any(
            "workflow records only" in item
            for item in report["limitations"]))
        markdown = report_markdown(report)
        self.assertIn("# Incident report:", markdown)
        self.assertIn("Root cause (confirmed)", markdown)
        self.assertIn("auth.log \\| raw", markdown)
        self.assertIn("account_security_action", markdown)
        self.assertIn("Retest passed", markdown)
        self.assertEqual(
            markdown,
            self.service.incident_report_markdown(
                case_id, sample_events()).replace(
                    report["generated_at"], report["generated_at"]))
        with self.assertRaises(ValueError):
            report_markdown({"nope": True})

    def test_report_without_events_states_absence(self):
        case_id = self.investigating_case()
        report = self.service.incident_report(case_id)
        self.assertIsNone(report["investigation"])
        self.assertTrue(any(
            "absent, not empty" in item
            for item in report["limitations"]))

    def test_summary_counts(self):
        self.investigating_case()
        summary = self.service.summary()
        self.assertEqual(summary["open_cases"], 1)
        self.assertEqual(summary["by_state"]["investigating"], 1)
        self.assertEqual(summary["open_by_severity"]["high"], 1)
        self.assertEqual(summary["unassigned_open"], 0)


class ConcurrencyTests(BlueTeamTestCase):
    def test_concurrent_enqueue_and_queue(self):
        errors = []

        def work(index):
            try:
                self.service.enqueue_incident(
                    incident(f"INC-{index:03d}",
                             alert_id=f"AL-{index:03d}"),
                    alert(f"AL-{index:03d}"), actor="lead")
                self.service.queue()
            except Exception as exc:  # collected, asserted below
                errors.append(exc)

        threads = [threading.Thread(target=work, args=(i,))
                   for i in range(20)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(len(self.service.queue(limit=100)), 20)


if __name__ == "__main__":
    unittest.main()
