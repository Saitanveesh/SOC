"""SOAR playbook/run tests: validation, approvals, recovery, records."""

import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (sets up sys.path)
from soc.soar import (
    ACTIONS,
    EXECUTION_NOTE,
    SoarEngine,
    builtin_playbooks,
    normalize_playbook,
    validate_playbook,
)


def custom_playbook(**overrides):
    playbook = {
        "playbook_id": "PB-CUSTOM-001",
        "title": "Custom defensive playbook",
        "trigger": {
            "alert_types": ["custom_alert"],
            "severities": ["high"],
        },
        "steps": [
            {
                "step_id": "notify",
                "title": "Notify the lead",
                "action": "notify",
            },
            {
                "step_id": "isolate",
                "title": "Request isolation",
                "action": "request_isolation",
                "approval_required": True,
            },
            {
                "step_id": "restore",
                "title": "Request restore",
                "action": "request_restore",
                "approval_required": True,
                "recovery_step": True,
            },
        ],
    }
    playbook.update(overrides)
    return playbook


class ValidationTests(unittest.TestCase):
    def test_builtin_catalogue(self):
        playbooks = builtin_playbooks()
        self.assertGreaterEqual(len(playbooks), 4)
        ids = {p["playbook_id"] for p in playbooks}
        self.assertTrue(
            {"PB-AUTH-001", "PB-NET-001", "PB-FILE-001", "PB-MON-001"}
            <= ids
        )
        for playbook in playbooks:
            self.assertEqual(validate_playbook(playbook), [])
            self.assertEqual(playbook["execution"], EXECUTION_NOTE)
            self.assertTrue(playbook["recovery_summary"])
            self.assertTrue(playbook["recovery_steps"])
            for step in playbook["steps"]:
                self.assertIn(step["action"], ACTIONS)
                self.assertEqual(step["execution"], EXECUTION_NOTE)

    def test_normalize_derives_recovery_summary(self):
        playbook = normalize_playbook(custom_playbook())
        self.assertIn("Request restore", playbook["recovery_summary"])
        self.assertEqual(len(playbook["recovery_steps"]), 1)
        self.assertFalse(playbook["steps"][0]["approval_required"])

    def test_validation_errors(self):
        self.assertTrue(validate_playbook("nope"))
        self.assertTrue(validate_playbook({}))
        bad = custom_playbook(playbook_id="bad id!")
        self.assertTrue(any("playbook_id" in e for e in validate_playbook(bad)))
        bad = custom_playbook(trigger={"alert_types": [], "severities": []})
        self.assertTrue(any("trigger" in e for e in validate_playbook(bad)))
        bad = custom_playbook(
            trigger={"alert_types": [], "severities": ["severe"]}
        )
        self.assertTrue(any("severities" in e for e in validate_playbook(bad)))
        bad = custom_playbook(steps=[])
        self.assertTrue(any("steps" in e for e in validate_playbook(bad)))
        bad = custom_playbook()
        bad["steps"][0]["action"] = "run_command"
        errors = validate_playbook(bad)
        self.assertTrue(any("action" in e for e in errors))
        bad = custom_playbook()
        bad["steps"][1]["step_id"] = "notify"
        self.assertTrue(
            any("used twice" in e for e in validate_playbook(bad))
        )
        bad = custom_playbook()
        bad["steps"][0]["approval_required"] = "yes"
        self.assertTrue(
            any("approval_required" in e for e in validate_playbook(bad))
        )
        bad = custom_playbook(unknown_field=1)
        self.assertTrue(
            any("unknown field" in e for e in validate_playbook(bad))
        )
        with self.assertRaises(ValueError):
            normalize_playbook(bad)


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "soc.db")
        self.engine = SoarEngine(self.db)

    def tearDown(self):
        self.engine.close()
        self.tmp.cleanup()

    def test_seed_is_idempotent(self):
        first = self.engine.seed_builtin_playbooks()
        second = self.engine.seed_builtin_playbooks()
        self.assertEqual(len(first), len(second))
        self.assertGreaterEqual(len(first), 4)

    def test_add_get_list_and_replace_rules(self):
        added = self.engine.add_playbook(custom_playbook())
        self.assertFalse(added["builtin"])
        self.assertEqual(
            self.engine.get_playbook("PB-CUSTOM-001")["title"],
            "Custom defensive playbook",
        )
        with self.assertRaises(ValueError):
            self.engine.add_playbook(custom_playbook())
        replaced = self.engine.add_playbook(
            custom_playbook(title="Renamed"), replace=True
        )
        self.assertEqual(replaced["title"], "Renamed")
        with self.assertRaises(ValueError):
            self.engine.add_playbook(
                custom_playbook(playbook_id="PB-AUTH-001"), replace=True
            )
        self.assertIsNone(self.engine.get_playbook("PB-MISSING"))

    def test_matching_playbooks(self):
        matches = self.engine.matching_playbooks(
            alert_type="authentication_failure", severity="high"
        )
        self.assertIn("PB-AUTH-001", [p["playbook_id"] for p in matches])
        matches = self.engine.matching_playbooks(severity="info")
        self.assertEqual(matches, [])
        with self.assertRaises(ValueError):
            self.engine.matching_playbooks(severity="severe")

    def _advance_all(self, run, actor="alice"):
        while run["current_step"] is not None:
            kwargs = {}
            if run["current_step"]["approval_required"]:
                kwargs = {
                    "approved_by": "faculty-one",
                    "approved_by_role": "faculty",
                }
            run = self.engine.advance_step(
                run["run_id"], actor=actor, note="Done by hand.", **kwargs
            )
        return run

    def test_full_run_lifecycle(self):
        run = self.engine.start_run(
            "PB-AUTH-001",
            requester="alice",
            incident_id="INC-1",
            alert_id="ALERT-1",
            exercise_id="EX-1",
        )
        self.assertEqual(run["status"], "running")
        self.assertEqual(run["execution"], EXECUTION_NOTE)
        self.assertEqual(run["current_step"]["step_id"], "notify-lead")
        self.assertEqual(run["audit_entry"]["action"], "soar_run_started")
        run = self._advance_all(run)
        self.assertEqual(run["status"], "completed")
        self.assertIsNone(run["current_step"])
        self.assertTrue(
            all(s["status"] == "completed" for s in run["step_states"])
        )
        actions = [h["action"] for h in run["history"]]
        self.assertEqual(actions[0], "run_started")
        self.assertEqual(actions[-1], "run_completed")
        self.assertEqual(
            run["audit_entry"]["action"], "soar_run_completed"
        )
        with self.assertRaises(ValueError):
            self.engine.advance_step(
                run["run_id"], actor="alice", note="again"
            )

    def test_approval_gates(self):
        self.engine.add_playbook(custom_playbook())
        run = self.engine.start_run("PB-CUSTOM-001", requester="alice")
        run = self.engine.advance_step(
            run["run_id"], actor="alice", note="Lead notified."
        )
        self.assertEqual(run["status"], "awaiting_approval")
        # No approver.
        with self.assertRaises(ValueError):
            self.engine.advance_step(
                run["run_id"], actor="alice", note="Isolation requested."
            )
        # Approver is the requester.
        with self.assertRaises(ValueError):
            self.engine.advance_step(
                run["run_id"], actor="alice", note="Isolation requested.",
                approved_by="alice", approved_by_role="admin",
            )
        # Approver role not allowed.
        with self.assertRaises(ValueError):
            self.engine.advance_step(
                run["run_id"], actor="alice", note="Isolation requested.",
                approved_by="bob", approved_by_role="viewer",
            )
        # Analyst approver works.
        run = self.engine.advance_step(
            run["run_id"], actor="alice", note="Isolation requested.",
            approved_by="bob", approved_by_role="analyst",
        )
        self.assertEqual(run["step_states"][1]["approved_by"], "bob")

    def test_manual_note_and_actor_required(self):
        run = self.engine.start_run("PB-NET-001", requester="alice")
        with self.assertRaises(ValueError):
            self.engine.advance_step(run["run_id"], actor="alice", note="")
        with self.assertRaises(ValueError):
            self.engine.advance_step(run["run_id"], actor="", note="done")
        with self.assertRaises(ValueError):
            self.engine.start_run("PB-NET-001", requester="")
        with self.assertRaises(ValueError):
            self.engine.start_run("PB-MISSING", requester="alice")

    def test_cancel_surfaces_recovery(self):
        run = self.engine.start_run("PB-FILE-001", requester="alice")
        run = self.engine.advance_step(
            run["run_id"], actor="alice", note="Lead notified."
        )
        cancelled = self.engine.cancel_run(
            run["run_id"], actor="alice", note="Exercise stopped."
        )
        self.assertEqual(cancelled["status"], "cancelled")
        self.assertTrue(cancelled["recovery_required"])
        self.assertTrue(cancelled["recovery_steps"])
        self.assertIn("clean snapshot", cancelled["recovery_summary"])
        self.assertEqual(
            cancelled["audit_entry"]["action"], "soar_run_cancelled"
        )
        statuses = [s["status"] for s in cancelled["step_states"]]
        self.assertEqual(statuses[0], "completed")
        self.assertTrue(all(s == "skipped" for s in statuses[1:]))
        with self.assertRaises(ValueError):
            self.engine.cancel_run(
                run["run_id"], actor="alice", note="again"
            )

    def test_fail_surfaces_recovery(self):
        run = self.engine.start_run("PB-MON-001", requester="alice")
        failed = self.engine.fail_run(
            run["run_id"], actor="bob", note="Monitor still down."
        )
        self.assertEqual(failed["status"], "failed")
        self.assertTrue(failed["recovery_required"])
        self.assertTrue(failed["recovery_steps"])

    def test_list_runs_and_persistence(self):
        run = self.engine.start_run("PB-NET-001", requester="alice")
        self.engine.start_run("PB-AUTH-001", requester="bob")
        self.assertEqual(len(self.engine.list_runs()), 2)
        self.assertEqual(
            len(self.engine.list_runs(playbook_id="PB-NET-001")), 1
        )
        self.assertEqual(
            len(self.engine.list_runs(status="running")), 2
        )
        with self.assertRaises(ValueError):
            self.engine.list_runs(status="bogus")
        self.assertIsNone(self.engine.get_run("SOAR-MISSING"))
        self.engine.close()
        self.engine = SoarEngine(self.db)
        reopened = self.engine.get_run(run["run_id"])
        self.assertEqual(reopened["status"], "running")
        self.assertEqual(reopened["requester"], "alice")
        # Builtins were not duplicated on reopen.
        self.assertEqual(len(self.engine.list_playbooks()), 4)

    def test_audit_entries_are_platform_shaped(self):
        run = self.engine.start_run("PB-NET-001", requester="alice")
        run = self.engine.advance_step(
            run["run_id"], actor="alice", note="Lead notified."
        )
        for entry in run["audit_entries"]:
            for field in ("actor", "action", "target", "result", "detail"):
                self.assertIn(field, entry)
            self.assertEqual(entry["target"], run["run_id"])


if __name__ == "__main__":
    unittest.main()
