"""End-to-end demo test: seed twice, log in, import, report, sockets.

The socket part uses http.client in the test only, against a real
server bound to an ephemeral loopback port.
"""

import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path

import helpers
from soc.demo import EXERCISE_ID, seed_demo
from soc.server import SOCApplication, make_server


class DemoSeedTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "soc.db")

    def tearDown(self):
        self.tmp.cleanup()

    def test_seed_twice_is_idempotent(self):
        first = seed_demo(self.db)
        second = seed_demo(self.db)
        self.assertEqual(first["counts"], second["counts"])
        self.assertTrue(first["demo_data"])
        self.assertGreater(first["counts"]["events"], 0)
        self.assertGreater(first["counts"]["alerts"], 0)
        self.assertEqual(first["counts"]["users"], 3)
        self.assertEqual(first["counts"]["assets"], 4)
        self.assertEqual(second["created"]["users"], 0)
        self.assertEqual(second["created"]["assets"], 0)
        self.assertEqual(second["created"]["vms"], 0)
        self.assertEqual(second["import"]["imported"], 0)

    def test_demo_flow_through_api(self):
        seed_demo(self.db)
        app = SOCApplication(self.db)

        def call(method, path, body=None, cookie=""):
            headers = {"Content-Type": "application/json"}
            if cookie:
                headers["Cookie"] = cookie
            status, response_headers, payload = app.handle(
                method, path, headers,
                json.dumps(body).encode() if body is not None else b"",
            )
            return status, response_headers, json.loads(payload)

        status, headers, _ = call(
            "POST", "/api/login",
            {"username": "analyst", "password": "demo-analyst-change-me"},
        )
        self.assertEqual(status, 200)
        cookie = headers["Set-Cookie"].split(";")[0]

        status, _, overview = call("GET", "/api/overview", cookie=cookie)
        self.assertEqual(status, 200)
        self.assertTrue(overview["demo_data"])
        self.assertGreater(overview["counts"]["events"], 0)
        self.assertGreater(overview["counts"]["assets"], 0)

        sample = (
            helpers.ROOT / "monitoring/samples/suricata.synthetic.jsonl"
        ).read_text(encoding="utf-8").replace("T10:", "T11:")
        status, _, report = call(
            "POST", "/api/import",
            {"format": "suricata", "instance_id": "PTI-01",
             "exercise_id": "EX-E2E-001", "text": sample,
             "synthetic": True},
            cookie,
        )
        self.assertEqual(status, 200)
        self.assertGreater(report["imported"], 0)
        self.assertIn("correlation", report)

        status, _, exercise_report = call(
            "GET", f"/api/reports/{EXERCISE_ID}", cookie=cookie
        )
        self.assertEqual(status, 200)
        self.assertGreater(exercise_report["event_count"], 0)
        self.assertGreater(exercise_report["alert_count"], 0)


class RealServerTests(unittest.TestCase):
    def test_server_on_ephemeral_port_with_cookie_flow(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "soc.db")
            seed_demo(db)
            web_dir = Path(tmp) / "web"
            web_dir.mkdir()
            (web_dir / "index.html").write_text(
                "<html><title>SOC demo</title></html>", encoding="utf-8"
            )
            (web_dir / "app.js").write_text("// demo", encoding="utf-8")
            (web_dir / "styles.css").write_text("/* demo */", encoding="utf-8")
            app = SOCApplication(db, web_dir=web_dir)
            server = make_server("127.0.0.1", 0, app)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                connection = http.client.HTTPConnection(
                    "127.0.0.1", port, timeout=5
                )
                connection.request("GET", "/")
                response = connection.getresponse()
                self.assertEqual(response.status, 200)
                self.assertIn(b"SOC demo", response.read())

                connection.request("GET", "/api/health")
                response = connection.getresponse()
                self.assertEqual(response.status, 401)
                response.read()

                connection.request(
                    "POST", "/api/login",
                    body=json.dumps({
                        "username": "admin",
                        "password": "demo-admin-change-me",
                    }),
                    headers={"Content-Type": "application/json"},
                )
                response = connection.getresponse()
                self.assertEqual(response.status, 200)
                cookie = response.getheader("Set-Cookie").split(";")[0]
                response.read()

                connection.request(
                    "GET", "/api/health", headers={"Cookie": cookie}
                )
                response = connection.getresponse()
                self.assertEqual(response.status, 200)
                health = json.loads(response.read())
                self.assertTrue(health["demo_data"])
                connection.close()
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
