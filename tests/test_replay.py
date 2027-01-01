"""Replay tests: determinism, frame order/state, annotations, access."""

import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (sets up sys.path)
from soc.platform import Platform
from soc.replay import (
    ReplayAnnotations,
    attach_annotations,
    build_replay,
    can_view_replay,
    frame_at,
    replay_slice,
)
from soc.storage import EventStore

EXERCISE = "EX-REPLAY-001"
INSTANCE = "PTI-01"


def endpoint(event_id, timestamp, role="victim", severity="low"):
    return {
        "kind": "endpoint_event",
        "event_id": event_id,
        "exercise_id": EXERCISE,
        "instance_id": INSTANCE,
        "timestamp": timestamp,
        "role": role,
        "event_type": "authentication_failure",
        "summary": "Synthetic failed logon",
        "severity": severity,
        "source": "synthetic",
        "synthetic": True,
    }


def network(event_id, timestamp, source="attacker", target="victim"):
    return {
        "kind": "network_event",
        "event_id": event_id,
        "exercise_id": EXERCISE,
        "instance_id": INSTANCE,
        "timestamp": timestamp,
        "source_role": source,
        "destination_role": target,
        "protocol": "tcp",
        "destination_port": 443,
        "summary": "Synthetic exercise traffic",
        "severity": "high",
        "source": "synthetic",
        "synthetic": True,
    }


def alert(alert_id, timestamp, evidence):
    return {
        "kind": "security_alert",
        "alert_id": alert_id,
        "exercise_id": EXERCISE,
        "instance_id": INSTANCE,
        "timestamp": timestamp,
        "title": "Synthetic repeated failures",
        "severity": "high",
        "evidence_event_ids": evidence,
        "status": "open",
        "source": "synthetic",
        "synthetic": True,
    }


class ReplayTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.store = EventStore(root / "events.db")
        self.platform = Platform(root / "platform.db")
        self.store.insert_many([
            network("EVT-NET-1", "2026-01-01T10:00:00+00:00"),
            endpoint("EVT-AUTH-1", "2026-01-01T10:01:00+00:00"),
            endpoint("EVT-AUTH-2", "2026-01-01T10:02:00+00:00"),
            alert("ALERT-1", "2026-01-01T10:02:00+00:00",
                  ["EVT-AUTH-1", "EVT-AUTH-2"]),
            network("EVT-LOG-1", "2026-01-01T10:03:00+00:00",
                    source="victim", target="monitor"),
            # Another exercise must not leak into this replay.
            {**endpoint("EVT-OTHER", "2026-01-01T10:01:30+00:00"),
             "exercise_id": "EX-OTHER"},
        ])
        self.store.create_incident(
            incident_id="INC-1", exercise_id=EXERCISE,
            instance_id=INSTANCE, alert_id="ALERT-1",
            summary="Synthetic incident", synthetic=True,
        )
        self.platform.register_evidence({
            "evidence_id": "EVD-1",
            "instance_id": INSTANCE,
            "exercise_id": EXERCISE,
            "incident_id": "INC-1",
            "name": "Synthetic evidence bundle",
            "sha256": "a" * 64,
            "registered_by": "faculty-one",
            "synthetic": True,
        })
        self.platform.audit("analyst-one", "incident_update", "INC-1",
                            "success", f"exercise {EXERCISE}")
        self.platform.audit("analyst-one", "login", "console", "success")

    def tearDown(self):
        self.store.close()
        self.platform.close()
        self.tmp.cleanup()

    def build(self, **kwargs):
        kwargs.setdefault("exercise_id", EXERCISE)
        return build_replay(store=self.store, platform=self.platform,
                            instance_id=INSTANCE, **kwargs)


class TestBuildReplay(ReplayTestCase):
    def test_frames_sorted_with_kind_order_at_same_time(self):
        replay = self.build()
        kinds = [f["kind"] for f in replay["frames"]]
        self.assertEqual(replay["executes"], "nothing - read-only replay")
        self.assertEqual(replay["frame_count"], len(replay["frames"]))
        self.assertEqual(
            [f["index"] for f in replay["frames"]],
            list(range(len(replay["frames"]))),
        )
        timestamps = [f["timestamp"] for f in replay["frames"]
                      if f["timestamp"] and "2026-01-01" in f["timestamp"]]
        self.assertEqual(timestamps, sorted(timestamps))
        # At 10:02 the event comes before the alert it evidences.
        at_alert = [f for f in replay["frames"]
                    if f["timestamp"] == "2026-01-01T10:02:00+00:00"]
        self.assertEqual([f["kind"] for f in at_alert], ["event", "alert"])
        self.assertNotIn("EVT-OTHER",
                         [f["record_id"] for f in replay["frames"]])
        for expected in ("event", "alert", "incident", "evidence",
                         "audit"):
            self.assertIn(expected, kinds)

    def test_provenance_and_active_edges_accumulate(self):
        replay = self.build()
        by_id = {f["record_id"]: f for f in replay["frames"]}
        self.assertEqual(by_id["EVT-NET-1"]["provenance"], "observed")
        self.assertEqual(by_id["ALERT-1"]["provenance"], "observed")
        self.assertEqual(by_id["INC-1"]["provenance"], "recorded")
        self.assertEqual(by_id["EVD-1"]["provenance"], "recorded")
        first_edges = by_id["EVT-NET-1"]["active_edges"]
        self.assertEqual(
            [(e["source_role"], e["target_role"], e["provenance"])
             for e in first_edges],
            [("attacker", "victim", "observed")],
        )
        # Both edges are active at the second network event...
        at_log = {
            (e["source_role"], e["target_role"])
            for e in by_id["EVT-LOG-1"]["active_edges"]
        }
        self.assertEqual(at_log,
                         {("attacker", "victim"), ("victim", "monitor")})
        # ...but audit fix: edges expire after last_seen + window,
        # so by the final (much later) frame none is still active.
        self.assertEqual(replay["after"]["active_edges"], [])

    def test_before_after_and_state_summary(self):
        replay = self.build()
        self.assertEqual(replay["before"]["events_so_far"], 0)
        self.assertEqual(replay["before"]["active_edges"], [])
        after = replay["after"]
        self.assertEqual(after["events_so_far"], 4)
        self.assertEqual(after["alerts_so_far"], 1)
        self.assertEqual(after["open_incidents"], 1)
        self.assertEqual(after["affected_roles"], ["monitor", "victim"])
        self.assertIn("attacker", after["last_seen_by_role"])
        last = replay["frames"][-1]
        self.assertEqual(last["state_summary"]["events_so_far"],
                         after["events_so_far"])

    def test_determinism_and_hash_excludes_generated_at(self):
        one = self.build()
        two = self.build()
        self.assertEqual(one["replay_id"], two["replay_id"])
        self.assertEqual(one["consistency_hash"],
                         two["consistency_hash"])
        self.assertTrue(one["replay_id"].startswith("RPL-"))
        self.assertEqual(len(one["consistency_hash"]), 64)

    def test_incident_narrowing_and_unknown_incident(self):
        replay = self.build(incident_id="INC-1")
        ids = [f["record_id"] for f in replay["frames"]]
        self.assertIn("ALERT-1", ids)
        self.assertIn("EVT-AUTH-1", ids)
        self.assertIn("EVD-1", ids)
        self.assertNotIn("EVT-NET-1", ids)
        with self.assertRaises(ValueError):
            self.build(incident_id="INC-MISSING")

    def test_window_filter_and_validation(self):
        replay = self.build(since="2026-01-01T10:01:00+00:00",
                            until="2026-01-01T10:02:00+00:00")
        ids = [f["record_id"] for f in replay["frames"]]
        self.assertEqual(ids, ["EVT-AUTH-1", "EVT-AUTH-2", "ALERT-1"])
        self.assertEqual(replay["window"]["since"],
                         "2026-01-01T10:01:00+00:00")
        with self.assertRaises(ValueError):
            self.build(since="not-a-time")
        with self.assertRaises(ValueError):
            self.build(since="2026-01-02T00:00:00+00:00",
                       until="2026-01-01T00:00:00+00:00")

    def test_incident_update_becomes_response_frame(self):
        self.store.update_incident(
            "INC-1", status="resolved",
            resolution="Synthetic exercise finished",
        )
        replay = self.build()
        responses = [f for f in replay["frames"]
                     if f["kind"] == "response"]
        self.assertEqual(len(responses), 1)
        self.assertEqual(responses[0]["status"], "resolved")
        self.assertEqual(replay["after"]["open_incidents"], 0)

    def test_audit_of_other_exercise_is_not_shown(self):
        replay = self.build()
        audit = [f for f in replay["frames"] if f["kind"] == "audit"]
        self.assertEqual(len(audit), 1)
        self.assertIn("INC-1", audit[0]["summary"])

    def test_empty_and_list_store(self):
        empty = build_replay()
        self.assertEqual(empty["frame_count"], 0)
        self.assertEqual(empty["before"], empty["after"])
        self.assertTrue(empty["source_notes"])
        listed = build_replay(
            store=[network("EVT-L-1", "2026-01-01T10:00:00+00:00")],
            instance_id=INSTANCE, exercise_id=EXERCISE,
        )
        self.assertEqual(listed["frame_count"], 1)
        self.assertEqual(listed["frames"][0]["roles"],
                         ["attacker", "victim"])


class TestFrameAccess(ReplayTestCase):
    def test_frame_at_bounds(self):
        replay = self.build()
        self.assertEqual(frame_at(replay, 0)["index"], 0)
        with self.assertRaises(IndexError):
            frame_at(replay, replay["frame_count"])
        with self.assertRaises(IndexError):
            frame_at(replay, -1)
        with self.assertRaises(ValueError):
            frame_at(replay, True)
        with self.assertRaises(ValueError):
            frame_at({"nope": []}, 0)

    def test_replay_slice(self):
        replay = self.build()
        self.assertEqual(len(replay_slice(replay, 1, 3)), 2)
        self.assertEqual(replay_slice(replay, -1)[0]["index"],
                         replay["frame_count"] - 1)
        with self.assertRaises(ValueError):
            replay_slice(replay, "1")

    def test_frame_at_returns_a_copy(self):
        replay = self.build()
        frame = frame_at(replay, 0)
        frame["title"] = "changed"
        self.assertNotEqual(replay["frames"][0]["title"], "changed")


class TestAnnotations(unittest.TestCase):
    def test_add_list_and_validation(self):
        with ReplayAnnotations(":memory:") as notes:
            added = notes.add("RPL-1", 2, "faculty-one", "faculty",
                              "Notice the failures start here.",
                              exercise_id=EXERCISE)
            self.assertEqual(added["frame_index"], 2)
            self.assertIsNone(added["student_username"])
            notes.add("RPL-1", 0, "student-one", "student",
                      "My note", exercise_id=EXERCISE,
                      student_username="student-one")
            notes.add("RPL-2", 0, "faculty-one", "faculty", "Other")
            listed = notes.list("RPL-1")
            self.assertEqual([n["frame_index"] for n in listed], [0, 2])
            self.assertEqual(listed[0]["student_username"], "student-one")
            for bad in (
                ("", 0, "a", "faculty", "note"),
                ("RPL-1", -1, "a", "faculty", "note"),
                ("RPL-1", 0, "", "faculty", "note"),
                ("RPL-1", 0, "a", "superuser", "note"),
                ("RPL-1", 0, "a", "faculty", "  "),
                ("RPL-1", 0, "a", "faculty", "x" * 2001),
            ):
                with self.assertRaises(ValueError):
                    notes.add(*bad)

    def test_attach_annotations_keeps_hash(self):
        replay = build_replay(
            store=[network("EVT-L-1", "2026-01-01T10:00:00+00:00")],
            instance_id=INSTANCE, exercise_id=EXERCISE,
        )
        with ReplayAnnotations(":memory:") as notes:
            notes.add(replay["replay_id"], 0, "faculty-one", "faculty",
                      "Start here", exercise_id=EXERCISE)
            attached = attach_annotations(
                replay, notes.list(replay["replay_id"])
            )
        self.assertEqual(attached["consistency_hash"],
                         replay["consistency_hash"])
        self.assertEqual(
            attached["frames"][0]["annotations"][0]["note"],
            "Start here",
        )
        self.assertNotIn("annotations", replay["frames"][0])


class TestCanViewReplay(unittest.TestCase):
    def setUp(self):
        self.replay = {"exercise_id": EXERCISE, "instance_id": INSTANCE}

    def test_staff_roles(self):
        for role in ("admin", "faculty", "analyst", "viewer"):
            self.assertTrue(can_view_replay(role, "anyone", self.replay))

    def test_student_needs_matching_assignment(self):
        assignments = [{
            "assignment_id": "ASG-1",
            "exercise_pack_id": EXERCISE,
            "student_usernames": ["student-one", "student-two"],
        }]
        self.assertTrue(can_view_replay(
            "student", "student-one", self.replay, assignments))
        self.assertFalse(can_view_replay(
            "student", "student-three", self.replay, assignments))
        self.assertFalse(can_view_replay(
            "student", "student-one", self.replay, None))
        self.assertFalse(can_view_replay(
            "student", "student-one", {"exercise_id": None}, assignments))

    def test_student_result_link_and_other_exercise(self):
        result = [{"student_username": "student-one",
                   "exercise_id": EXERCISE}]
        self.assertTrue(can_view_replay(
            "student", "student-one", self.replay, result))
        other = [{"student_username": "student-one",
                  "exercise_id": "EX-OTHER"}]
        self.assertFalse(can_view_replay(
            "student", "student-one", self.replay, other))

    def test_unknown_roles_and_class_group_fail_closed(self):
        self.assertFalse(can_view_replay("superuser", "x", self.replay))
        self.assertFalse(can_view_replay(None, "x", self.replay))
        class_only = [{"exercise_id": EXERCISE,
                       "class_group": "group-a",
                       "student_usernames": []}]
        self.assertFalse(can_view_replay(
            "student", "student-one", self.replay, class_only))


if __name__ == "__main__":
    unittest.main()
