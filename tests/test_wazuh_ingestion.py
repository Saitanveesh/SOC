"""Wazuh client (fake transport) and log ingestion service (temp files)."""

import base64
import json
import os
import tempfile
import time
import unittest
from pathlib import Path

import helpers  # noqa: F401  (path setup)
from soc.ingestion_service import IngestionService
from soc.storage import EventStore
from soc.wazuh import (
    WazuhAuthError,
    WazuhClient,
    WazuhValidationError,
)

BASE = "https://192.168.50.30:55000"
ROLE_MAP = {
    "fictional-windows-victim": "victim",
    "192.0.2.10": "attacker",
    "192.0.2.20": "victim",
}


def wazuh_line(minute, level=5, agent="fictional-windows-victim"):
    return json.dumps({
        "timestamp": f"2026-01-01T10:{minute:02d}:00.000+0000",
        "rule": {"level": level, "id": "100001",
                 "description": "Failed login",
                 "groups": ["authentication_failed"]},
        "agent": {"name": agent},
        "data": {"dstuser": "fictional.employee"},
    }) + "\n"


class FakeWazuhTransport:
    def __init__(self, agents=None, fail=False):
        self.calls = []
        self.agents = agents if agents is not None else [
            {"id": "001", "name": "victim-1", "status": "active",
             "ip": "192.0.2.20"},
            {"id": "002", "name": "monitor-1", "status": "disconnected",
             "ip": "192.0.2.30"},
            {"id": "003", "name": "attacker-1", "status": "active",
             "ip": "192.0.2.10"},
        ]
        self.fail = fail
        self.expire_first_token = False
        self._token_uses = 0

    def __call__(self, method, url, headers, body):
        self.calls.append({
            "method": method, "url": url, "headers": dict(headers),
        })
        if self.fail:
            raise ConnectionError("connection refused")
        if url.endswith("/security/user/authenticate"):
            return 200, {}, b'{"data": {"token": "jwt-token-value"}}'
        if self.expire_first_token:
            self._token_uses += 1
            if self._token_uses == 1:
                return 401, {}, b'{"detail": "token expired"}'
        if "/agents" in url:
            payload = {"data": {"affected_items": self.agents,
                                "total_affected_items": len(self.agents)}}
            return 200, {}, json.dumps(payload).encode()
        if url.endswith("/manager/status"):
            payload = {"data": {"wazuh-managerd": "running",
                                "wazuh-apid": "running"}}
            return 200, {}, json.dumps(payload).encode()
        return 404, {}, b'{"detail": "not found"}'


class WazuhClientTests(unittest.TestCase):
    def test_password_auth_flow_and_agents(self):
        transport = FakeWazuhTransport()
        client = WazuhClient(
            BASE, username="soc-reader", password="reader-password",
            transport=transport,
        )
        health = client.agent_health()
        self.assertEqual(health["total"], 3)
        self.assertEqual(health["active"], 2)
        self.assertEqual(health["disconnected"], 1)
        self.assertFalse(health["mock"])
        auth_call, agents_call = transport.calls[0], transport.calls[1]
        self.assertTrue(
            auth_call["url"].endswith("/security/user/authenticate")
        )
        expected_basic = "Basic " + base64.b64encode(
            b"soc-reader:reader-password"
        ).decode()
        self.assertEqual(
            auth_call["headers"]["Authorization"], expected_basic
        )
        self.assertEqual(
            agents_call["headers"]["Authorization"],
            "Bearer jwt-token-value",
        )
        self.assertIn("/agents?limit=500", agents_call["url"])

    def test_token_auth_skips_authenticate(self):
        transport = FakeWazuhTransport()
        client = WazuhClient(BASE, token="direct-token",
                             transport=transport)
        status = client.manager_status()
        self.assertEqual(status["wazuh-managerd"], "running")
        self.assertEqual(len(transport.calls), 1)
        self.assertEqual(
            transport.calls[0]["headers"]["Authorization"],
            "Bearer direct-token",
        )

    def test_expired_cached_token_reauthenticates_once(self):
        transport = FakeWazuhTransport()
        transport.expire_first_token = True
        client = WazuhClient(
            BASE, username="soc-reader", password="reader-password",
            transport=transport,
        )
        self.assertEqual(client.agent_health()["total"], 3)
        auth_calls = [
            c for c in transport.calls
            if c["url"].endswith("/security/user/authenticate")
        ]
        self.assertEqual(len(auth_calls), 2)

    def test_health_down_never_raises_and_no_credential_leak(self):
        client = WazuhClient(
            BASE, username="soc-reader", password="reader-password",
            transport=FakeWazuhTransport(fail=True),
        )
        health = client.health()
        self.assertEqual(health["status"], "down")
        self.assertFalse(health["mock"])
        self.assertFalse(health["connected"])
        self.assertNotIn("reader-password", health["detail"])
        self.assertNotIn("reader-password", repr(client))

    def test_auth_error_mapping(self):
        def handler(method, url, headers, body):
            return 401, {}, b'{"detail": "Invalid credentials"}'

        client = WazuhClient(
            BASE, username="soc-reader", password="wrong-password",
            transport=handler,
        )
        with self.assertRaises(WazuhAuthError) as caught:
            client.agents()
        self.assertNotIn("wrong-password", str(caught.exception))

    def test_ssrf_tls_and_credential_guards(self):
        with self.assertRaises(ValueError):
            WazuhClient("https://8.8.8.8:55000", token="t",
                        transport=FakeWazuhTransport())
        with self.assertRaises(ValueError):
            WazuhClient("http://192.0.2.30:55000", token="t",
                        transport=FakeWazuhTransport())
        with self.assertRaises(WazuhValidationError):
            WazuhClient(BASE, token="t", verify_tls=False,
                        transport=FakeWazuhTransport())
        with self.assertRaises(WazuhValidationError):
            WazuhClient(BASE, transport=FakeWazuhTransport())
        WazuhClient("https://wazuh.lan:55000", token="t",
                    transport=FakeWazuhTransport())


class IngestionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db_path = self.root / "db.sqlite"
        self.store = EventStore(self.db_path)
        self.log_path = self.root / "alerts.json"

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def make_service(self, mode="development", sources=None, **kwargs):
        if sources is None:
            sources = [{
                "name": "wazuh-alerts", "format": "wazuh",
                "path": str(self.log_path),
            }]
        return IngestionService(
            self.db_path, self.store, sources, mode=mode,
            role_map_provider=dict(ROLE_MAP),
            default_instance_id="PTI-01",
            default_exercise_id="EX-001",
            **kwargs,
        )

    def test_poll_imports_then_resumes_from_offset(self):
        self.log_path.write_text(wazuh_line(1) + wazuh_line(2))
        service = self.make_service()
        try:
            first = service.poll_once()
            self.assertEqual(first["imported"], 2)
            self.assertEqual(first["sources"][0]["state"], "ok")
            second = service.poll_once()
            self.assertEqual(second["imported"], 0)
            with self.log_path.open("a") as handle:
                handle.write(wazuh_line(3))
            third = service.poll_once()
            self.assertEqual(third["imported"], 1)
            status = service.status()[0]
            self.assertEqual(status["total_imported"], 3)
            self.assertEqual(status["state"], "ok")
            self.assertFalse(status["mock"])
            self.assertEqual(service.health()["status"], "healthy")
        finally:
            service.close()

    def test_offsets_survive_restart(self):
        self.log_path.write_text(wazuh_line(1))
        service = self.make_service()
        service.poll_once()
        service.close()
        service = self.make_service()
        try:
            self.assertEqual(service.poll_once()["imported"], 0)
            self.assertEqual(service.status()[0]["total_imported"], 1)
        finally:
            service.close()

    def test_partial_line_held_until_complete(self):
        line = wazuh_line(1)
        self.log_path.write_text(line[:40])
        service = self.make_service()
        try:
            result = service.poll_once()
            self.assertEqual(result["imported"], 0)
            self.assertEqual(result["sources"][0]["state"], "ok")
            with self.log_path.open("a") as handle:
                handle.write(line[40:])
            self.assertEqual(service.poll_once()["imported"], 1)
        finally:
            service.close()

    def test_missing_file_is_unavailable_not_fake(self):
        service = self.make_service()
        try:
            result = service.poll_once()
            source = result["sources"][0]
            self.assertEqual(source["state"], "unavailable")
            self.assertIn("not found", source["detail"])
            self.assertFalse(source["mock"])
            self.assertEqual(service.health()["status"], "down")
            # The file appearing later is picked up normally.
            self.log_path.write_text(wazuh_line(1))
            self.assertEqual(service.poll_once()["imported"], 1)
        finally:
            service.close()

    def test_rotation_and_truncation(self):
        self.log_path.write_text(wazuh_line(1) + wazuh_line(2))
        service = self.make_service()
        try:
            self.assertEqual(service.poll_once()["imported"], 2)
            # Rotation: new inode with new content.
            rotated = self.root / "alerts.json.new"
            rotated.write_text(wazuh_line(3))
            os.replace(rotated, self.log_path)
            self.assertEqual(service.poll_once()["imported"], 1)
            # Truncation in place: smaller than the stored offset.
            with self.log_path.open("a") as handle:
                handle.write(wazuh_line(5))
            self.assertEqual(service.poll_once()["imported"], 1)
            self.log_path.write_text(wazuh_line(4))
            result = service.poll_once()
            self.assertEqual(result["imported"], 1)
        finally:
            service.close()

    def test_reimported_content_dedupes(self):
        content = wazuh_line(1) + wazuh_line(2)
        self.log_path.write_text(content)
        service = self.make_service()
        try:
            self.assertEqual(service.poll_once()["imported"], 2)
            rotated = self.root / "alerts.json.new"
            rotated.write_text(content)
            os.replace(rotated, self.log_path)
            result = service.poll_once()
            self.assertEqual(result["imported"], 0)
            self.assertEqual(result["duplicates"], 2)
        finally:
            service.close()

    def test_laboratory_rejects_synthetic_source(self):
        self.log_path.write_text(wazuh_line(1))
        sources = [{
            "name": "synthetic-wazuh", "format": "wazuh",
            "path": str(self.log_path), "synthetic": True,
        }]
        service = self.make_service(mode="laboratory", sources=sources)
        try:
            result = service.poll_once()
            self.assertEqual(result["imported"], 0)
            self.assertEqual(result["rejected"], 1)
            self.assertIn(
                "synthetic", result["sources"][0]["rejected_reasons"][0]
            )
            self.assertEqual(self.store.stats()["total_events"], 0)
        finally:
            service.close()

    def test_development_synthetic_source_is_labelled(self):
        self.log_path.write_text(wazuh_line(1))
        sources = [{
            "name": "synthetic-wazuh", "format": "wazuh",
            "path": str(self.log_path), "synthetic": True,
        }]
        service = self.make_service(sources=sources)
        try:
            self.assertEqual(service.poll_once()["imported"], 1)
            records = self.store.query(instance_id="PTI-01",
                                       exercise_id="EX-001")
            self.assertTrue(records[0]["synthetic"])
        finally:
            service.close()

    def test_chunk_bound_leaves_rest_for_next_poll(self):
        self.log_path.write_text(
            "".join(wazuh_line(minute) for minute in range(1, 21))
        )
        service = self.make_service(max_chunk_bytes=1024)
        try:
            first = service.poll_once()
            self.assertGreater(first["imported"], 0)
            self.assertLess(first["imported"], 20)
            total = first["imported"]
            for _ in range(10):
                total += service.poll_once()["imported"]
                if total >= 20:
                    break
            self.assertEqual(total, 20)
        finally:
            service.close()

    def test_correlation_runs_after_import(self):
        calls = []

        def fake_correlation(store, instance_id, exercise_id):
            calls.append((instance_id, exercise_id))
            return {"alerts_created": 0, "duplicates": 0}

        self.log_path.write_text(wazuh_line(1))
        service = self.make_service(correlation=fake_correlation)
        try:
            result = service.poll_once()
            self.assertEqual(calls, [("PTI-01", "EX-001")])
            self.assertIn("correlation", result["sources"][0])
            service.poll_once()  # nothing new: no correlation run
            self.assertEqual(len(calls), 1)
        finally:
            service.close()

    def test_sysmon_xml_reparsed_and_deduped_on_change(self):
        xml_path = self.root / "sysmon.xml"
        event = (
            "<Event><System><EventID>1</EventID>"
            "<TimeCreated SystemTime=\"2026-01-01T10:04:00Z\" />"
            "<Computer>fictional-windows-victim</Computer></System>"
            "<EventData><Data Name=\"UtcTime\">2026-01-01 10:04:00.000"
            "</Data><Data Name=\"Image\">C:\\Apps\\app.exe</Data>"
            "</EventData></Event>"
        )
        xml_path.write_text(f"<Events>{event}</Events>")
        sources = [{
            "name": "sysmon", "format": "sysmon", "path": str(xml_path),
        }]
        service = self.make_service(sources=sources)
        try:
            self.assertEqual(service.poll_once()["imported"], 1)
            self.assertEqual(service.poll_once()["imported"], 0)
            second = event.replace("10:04:00", "10:05:00")
            xml_path.write_text(f"<Events>{event}{second}</Events>")
            result = service.poll_once()
            self.assertEqual(result["imported"], 1)
            self.assertEqual(result["duplicates"], 1)
        finally:
            service.close()

    def test_background_start_and_stop(self):
        self.log_path.write_text(wazuh_line(1))
        service = self.make_service()
        try:
            service.start(poll_seconds=0.05)
            self.assertTrue(service.running)
            for _ in range(100):
                if service.status()[0]["total_imported"] == 1:
                    break
                time.sleep(0.02)
            service.stop()
            self.assertFalse(service.running)
            self.assertEqual(service.status()[0]["total_imported"], 1)
        finally:
            service.close()


if __name__ == "__main__":
    unittest.main()
