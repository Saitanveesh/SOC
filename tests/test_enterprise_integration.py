"""Enterprise twin integration: endpoints, cache, AI ranking."""

import json
import tempfile
import threading
import unittest
from pathlib import Path

import helpers  # noqa: F401
from soc.ai_service import rank_recommendations, twin_context_pack
from soc.demo import seed_demo
from soc.knowledge_graph import KnowledgeGraph
from soc.server import SOCApplication
from test_twin_api import Client, PASSWORDS


class EnterpriseIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "soc.db")
        seed_demo(self.db)
        self.app = SOCApplication(self.db)
        self.analyst = Client(self.app)
        status, body = self.analyst.login("analyst")
        self.assertEqual(status, 200, body)
        self.viewer = Client(self.app)
        status, body = self.viewer.login("viewer")
        self.assertEqual(status, 200, body)

    def tearDown(self):
        self.tmp.cleanup()

    def test_entities_graph_exposure_sync_endpoints(self):
        for path in ("/api/twin/entities", "/api/twin/graph",
                     "/api/twin/exposure", "/api/twin/sync"):
            status, body = self.viewer.call("GET", path)
            self.assertEqual(status, 200, (path, body))
            self.assertIn("mode", body)
        status, body = self.viewer.call("GET", "/api/twin/entities")
        self.assertIn("entities", body)
        for entity in body["entities"]:
            self.assertIn(entity["provenance"],
                          ("observed", "configured", "inferred",
                           "stale", "unknown"))

    def test_whatif_prediction_and_validation(self):
        status, body = self.viewer.call(
            "POST", "/api/twin/whatif", {"changes": []})
        self.assertEqual(status, 403, body)
        status, body = self.analyst.call(
            "POST", "/api/twin/whatif", {"changes": []})
        self.assertEqual(status, 400, body)
        status, entities = self.analyst.call("GET", "/api/twin/entities")
        self.assertEqual(status, 200, entities)
        target = entities["entities"][0]["id"]
        status, body = self.analyst.call(
            "POST", "/api/twin/whatif",
            {"changes": [{"op": "isolate_vm", "entity_id": target}]})
        self.assertEqual(status, 200, body)
        self.assertTrue(body["predicted"])
        self.assertFalse(body["confirmed"])

    def test_twin_cache_and_concurrent_requests(self):
        results = []

        def fetch():
            client = Client(self.app)
            client.login("viewer")
            results.append(client.call("GET", "/api/twin")[0])
            results.append(client.call("GET", "/api/health")[0]
                           if False else
                           client.call("GET", "/api/mode")[0])

        threads = [threading.Thread(target=fetch) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertTrue(results)
        self.assertTrue(all(s == 200 for s in results), results)
        self.assertTrue(self.app._twin_cache)

    def test_ai_context_and_ranking(self):
        graph = KnowledgeGraph(
            [{"id": "vm:a", "type": "vm"},
             {"id": "segment:s", "type": "segment"}],
            [{"source_id": "vm:a", "target_id": "segment:s",
              "rel_type": "member_of", "provenance": "configured"}])
        pack = twin_context_pack("vm:a", graph, ["EV-1"])
        self.assertEqual(pack["evidence_ids"], ["EV-1"])
        self.assertIn("none", pack["execution"])
        ranked = rank_recommendations([
            {"title": "low", "severity": "low", "confidence": 0.9},
            {"title": "crit", "severity": "critical",
             "confidence": 0.8}])
        self.assertEqual(ranked[0]["title"], "crit")
        self.assertTrue(all(r["approval_required"] for r in ranked))


if __name__ == "__main__":
    unittest.main()
