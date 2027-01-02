"""Evidence graph tests: provenance, originals, traceability."""

import hashlib
import unittest

try:
    import helpers  # noqa: F401
except ModuleNotFoundError:
    from tests import helpers  # noqa: F401
from soc.evidence_model import (
    NODE_TYPES, EvidenceGraph, build_graph, make_node,
    make_relationship, sha256_text, trace_chain, traceability_report,
    verify_original,
)

TS = "2026-01-01T10:00:00+00:00"
ORIGINAL = ("Jan  1 10:00:01 victim sshd[42]: "
            "Failed password for fictional-user")


def node(node_id, node_type, **fields):
    return {"id": node_id, "type": node_type, "timestamp": TS, **fields}


def link(source_id, target_id, **fields):
    base = {"source_id": source_id, "target_id": target_id,
            "type": "leads_to", "source": "exercise record",
            "timestamp": TS, "basis": "recorded in the exercise log"}
    base.update(fields)
    return base


def full_chain_graph():
    graph = EvidenceGraph()
    ids = {}
    for stage in NODE_TYPES:
        ids[stage] = f"{stage}-1"
        graph.add_node(node(ids[stage], stage))
    for first, second in zip(NODE_TYPES, NODE_TYPES[1:]):
        graph.add_relationship(link(ids[first], ids[second]))
    return graph, ids


class NodeValidationTests(unittest.TestCase):
    def test_all_twelve_node_types_accepted(self):
        self.assertEqual(len(NODE_TYPES), 12)
        for stage in NODE_TYPES:
            self.assertEqual(make_node(node("n1", stage))["type"], stage)

    def test_unknown_type_and_missing_id_rejected(self):
        with self.assertRaises(ValueError):
            make_node(node("n1", "spaceship"))
        with self.assertRaises(ValueError):
            make_node({"type": "event"})
        with self.assertRaises(ValueError):
            make_node(node("n1", "event", timestamp="not-a-time"))

    def test_duplicate_node_id_rejected_not_overwritten(self):
        graph = EvidenceGraph([node("e1", "event", title="first")])
        with self.assertRaises(ValueError):
            graph.add_node(node("e1", "event", title="second"))
        self.assertEqual(graph.get_node("e1")["title"], "first")

    def test_extra_fields_preserved_in_attributes(self):
        made = make_node(node("e1", "event", severity="high"))
        self.assertEqual(made["attributes"]["severity"], "high")
        with self.assertRaises(ValueError):
            make_node(node("e1", "event",
                           attributes={"original_text": "sneaky"}))


class OriginalPreservationTests(unittest.TestCase):
    def test_hash_computed_and_verified(self):
        made = make_node(node("ev1", "evidence",
                              original_text=ORIGINAL))
        expected = hashlib.sha256(ORIGINAL.encode()).hexdigest()
        self.assertEqual(made["original_sha256"], expected)
        self.assertEqual(sha256_text(ORIGINAL), expected)
        self.assertTrue(verify_original(made)["verified"])

    def test_mismatched_supplied_hash_rejected(self):
        with self.assertRaises(ValueError):
            make_node(node("ev1", "evidence", original_text=ORIGINAL,
                           original_sha256="0" * 64))
        with self.assertRaises(ValueError):
            make_node(node("ev1", "evidence",
                           original_sha256="not-a-hash"))

    def test_human_description_never_overwrites_original(self):
        graph = EvidenceGraph([node(
            "ev1", "evidence", original_text=ORIGINAL,
            description="analyst summary of the failed login")])
        stored = graph.get_node("ev1")
        # description became the human description, not the original.
        self.assertEqual(stored["original_text"], ORIGINAL)
        self.assertIn("analyst summary", stored["human_description"])
        updated = graph.set_human_description("ev1", "rewritten note")
        self.assertEqual(updated["human_description"], "rewritten note")
        self.assertEqual(updated["original_text"], ORIGINAL)
        self.assertEqual(updated["original_sha256"],
                         sha256_text(ORIGINAL))
        self.assertTrue(verify_original(updated)["verified"])

    def test_original_cannot_be_changed_by_update(self):
        graph = EvidenceGraph([node("ev1", "evidence",
                                    original_text=ORIGINAL)])
        with self.assertRaises(ValueError):
            graph.update_node("ev1", original_text="tampered")
        with self.assertRaises(ValueError):
            graph.update_node("ev1", original_sha256="0" * 64)
        # Returned dicts are copies; mutating one changes nothing.
        copy = graph.get_node("ev1")
        copy["original_text"] = "tampered"
        self.assertEqual(graph.get_node("ev1")["original_text"],
                         ORIGINAL)

    def test_verify_original_honest_about_uncheckable(self):
        hash_only = make_node(node(
            "ev1", "evidence",
            original_sha256=sha256_text(ORIGINAL)))
        result = verify_original(hash_only)
        self.assertIsNone(result["verified"])
        self.assertIn("cannot be checked", result["detail"])
        altered = dict(hash_only, original_text="different text")
        self.assertFalse(verify_original(altered)["verified"])


class RelationshipProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.graph = EvidenceGraph(
            [node("exp1", "experiment"), node("a1", "asset")])

    def test_missing_source_timestamp_or_basis_rejected(self):
        for field in ("source", "timestamp", "basis"):
            bad = link("exp1", "a1")
            del bad[field]
            with self.assertRaises(ValueError, msg=field):
                self.graph.add_relationship(bad)
            blank = link("exp1", "a1", **{field: "   "})
            with self.assertRaises(ValueError, msg=field):
                self.graph.add_relationship(blank)
        self.assertEqual(self.graph.relationships(), [])

    def test_bad_timestamp_unknown_endpoint_self_loop_rejected(self):
        with self.assertRaises(ValueError):
            self.graph.add_relationship(
                link("exp1", "a1", timestamp="yesterday-ish"))
        with self.assertRaises(ValueError):
            self.graph.add_relationship(link("exp1", "ghost"))
        with self.assertRaises(ValueError):
            self.graph.add_relationship(link("exp1", "exp1"))

    def test_valid_relationship_keeps_provenance(self):
        made = self.graph.add_relationship(
            link("exp1", "a1", classification="confirmed"))
        self.assertEqual(made["source"], "exercise record")
        self.assertEqual(made["basis"],
                         "recorded in the exercise log")
        self.assertTrue(made["id"])
        with self.assertRaises(ValueError):
            make_relationship(link("exp1", "a1",
                                   classification="certain"))


class TraceabilityTests(unittest.TestCase):
    def test_complete_chain_experiment_to_retest(self):
        graph, ids = full_chain_graph()
        chain = graph.trace_chain()
        self.assertTrue(chain["complete"])
        self.assertEqual(chain["stages_covered"], list(NODE_TYPES))
        self.assertEqual(chain["missing_stages"], [])
        self.assertEqual(len(chain["relationships"]), 11)
        report = graph.completeness_report()
        self.assertTrue(report["complete"])
        self.assertEqual(report["missing_stages"], [])

    def test_missing_stages_listed(self):
        graph = build_graph(
            [node("exp1", "experiment"), node("e1", "event")],
            [link("exp1", "e1")])
        report = traceability_report(graph.to_dict())
        self.assertFalse(report["complete"])
        self.assertIn("retest", report["missing_stages"])
        self.assertIn("alert", report["missing_stages"])
        self.assertNotIn("event", report["missing_stages"])
        chain = trace_chain(graph)
        self.assertEqual(chain["stages_covered"],
                         ["experiment", "event"])
        self.assertIn("asset", chain["missing_stages"])

    def test_present_but_unreachable_stage_named(self):
        graph, ids = full_chain_graph()
        graph.add_node(node("orphan-retest", "retest"))
        # Break the chain: rebuild without incident -> infra_state.
        broken = EvidenceGraph()
        for stage in NODE_TYPES:
            broken.add_node(node(ids[stage], stage))
        for first, second in zip(NODE_TYPES, NODE_TYPES[1:]):
            if first != "incident":
                broken.add_relationship(link(ids[first], ids[second]))
        report = broken.completeness_report()
        self.assertFalse(report["complete"])
        self.assertEqual(report["missing_stages"], [])
        self.assertIn("retest", report["unreachable_stages"])
        self.assertIn("infra_state", report["unreachable_stages"])

    def test_no_experiment_anchor_reported(self):
        graph = build_graph([node("e1", "event")])
        report = graph.completeness_report()
        self.assertFalse(report["complete"])
        self.assertIsNone(report["experiment_id"])
        with self.assertRaises(ValueError):
            graph.trace_chain("e1")

    def test_find_path_and_neighbors(self):
        graph, ids = full_chain_graph()
        path = graph.find_path(ids["experiment"], ids["incident"])
        self.assertEqual([n["type"] for n in path["nodes"]],
                         ["experiment", "asset", "event", "alert",
                          "incident"])
        self.assertIsNone(graph.find_path(ids["retest"],
                                          ids["experiment"]))
        neighbors = graph.neighbors(ids["alert"], direction="both")
        self.assertEqual(len(neighbors), 2)


if __name__ == "__main__":
    unittest.main()
