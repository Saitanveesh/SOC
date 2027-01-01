"""Proxmox client and approval-gated operations, fake transport only."""

import json
import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (path setup)
from soc.platform import Platform
from soc.proxmox import (
    ProxmoxAuthError,
    ProxmoxClient,
    ProxmoxError,
    ProxmoxNotFound,
    ProxmoxOperations,
    ProxmoxUnavailable,
    ProxmoxValidationError,
)

TOKEN = "root@pam!soc=supersecretvalue"
BASE = "https://192.168.50.10:8006"


class FakeTransport:
    """Records requests; replies from a queue or a handler."""

    def __init__(self, replies=None, handler=None):
        self.calls = []
        self.replies = list(replies or [])
        self.handler = handler

    def __call__(self, method, url, headers, body):
        self.calls.append({
            "method": method, "url": url,
            "headers": dict(headers), "body": body,
        })
        if self.handler is not None:
            return self.handler(method, url, headers, body)
        if self.replies:
            return self.replies.pop(0)
        return 200, {}, b'{"data": "UPID:pve1:0001"}'


def make_client(transport=None, **kwargs):
    return ProxmoxClient(
        BASE, TOKEN, node="pve1",
        transport=transport or FakeTransport(), **kwargs
    )


class ClientRequestTests(unittest.TestCase):
    def test_auth_header_and_endpoint_paths(self):
        transport = FakeTransport()
        client = make_client(transport)
        client.version()
        client.nodes()
        client.list_vms()
        client.vm_status(None, 101)
        client.vm_config("pve1", 101)
        paths = [call["url"].split("/api2/json")[1]
                 for call in transport.calls]
        self.assertEqual(paths, [
            "/version", "/nodes", "/nodes/pve1/qemu",
            "/nodes/pve1/qemu/101/status/current",
            "/nodes/pve1/qemu/101/config",
        ])
        for call in transport.calls:
            self.assertEqual(
                call["headers"]["Authorization"], f"PVEAPIToken={TOKEN}"
            )

    def test_state_changing_endpoints_and_form_body(self):
        transport = FakeTransport()
        client = make_client(transport)
        client.clone_vm(None, 900, 101, "victim-1")
        client.start_vm(None, 101)
        client.create_snapshot(None, 101, "clean-state")
        client.rollback_snapshot(None, 101, "clean-state")
        client.delete_snapshot(None, 101, "clean-state")
        client.create_vm(None, 102, {"name": "monitor-1", "cores": 2,
                                     "memory": 4096})
        calls = [(c["method"], c["url"].split("/api2/json")[1])
                 for c in transport.calls]
        self.assertEqual(calls, [
            ("POST", "/nodes/pve1/qemu/900/clone"),
            ("POST", "/nodes/pve1/qemu/101/status/start"),
            ("POST", "/nodes/pve1/qemu/101/snapshot"),
            ("POST", "/nodes/pve1/qemu/101/snapshot/clean-state/rollback"),
            ("DELETE", "/nodes/pve1/qemu/101/snapshot/clean-state"),
            ("POST", "/nodes/pve1/qemu"),
        ])
        clone_body = transport.calls[0]["body"].decode()
        self.assertIn("newid=101", clone_body)
        self.assertIn("name=victim-1", clone_body)
        self.assertIn("full=1", clone_body)

    def test_data_envelope_unwrapped(self):
        transport = FakeTransport(
            replies=[(200, {}, b'{"data": [{"vmid": 101}]}')]
        )
        self.assertEqual(make_client(transport).list_vms(), [{"vmid": 101}])

    def test_error_mapping_and_token_sanitized(self):
        for status, error_type in (
            (401, ProxmoxAuthError),
            (403, ProxmoxAuthError),
            (404, ProxmoxNotFound),
            (500, ProxmoxError),
        ):
            body = json.dumps(
                {"message": f"failed with token {TOKEN} supersecretvalue"}
            ).encode()
            client = make_client(FakeTransport(replies=[(status, {}, body)]))
            with self.assertRaises(error_type) as caught:
                client.version()
            self.assertNotIn("supersecretvalue", str(caught.exception))
            self.assertEqual(caught.exception.status, status)

    def test_connection_error_is_unavailable_and_health_never_raises(self):
        def handler(method, url, headers, body):
            raise ConnectionError("connection refused")

        client = make_client(FakeTransport(handler=handler))
        with self.assertRaises(ProxmoxUnavailable):
            client.version()
        health = client.health()
        self.assertEqual(health["status"], "down")
        self.assertFalse(health["connected"])
        self.assertFalse(health["mock"])

    def test_health_healthy(self):
        transport = FakeTransport(
            replies=[(200, {}, b'{"data": {"release": "8.2"}}')]
        )
        health = make_client(transport).health()
        self.assertEqual(health["status"], "healthy")
        self.assertTrue(health["connected"])
        self.assertEqual(health["version"], "8.2")

    def test_token_not_in_repr(self):
        self.assertNotIn("supersecretvalue", repr(make_client()))

    def test_ssrf_and_scheme_guards(self):
        for url in (
            "http://192.0.2.10:8006",
            "https://8.8.8.8:8006",
            "https://169.254.169.254/latest",
            "https://example.com:8006",
            "https://0.0.0.0:8006",
        ):
            with self.assertRaises(ValueError, msg=url):
                ProxmoxClient(url, TOKEN, transport=FakeTransport())
        # Lab names and explicit allowlist entries are accepted.
        ProxmoxClient("https://pve1.local:8006", TOKEN,
                      transport=FakeTransport())
        ProxmoxClient("https://pve1.internal:8006", TOKEN,
                      transport=FakeTransport())
        ProxmoxClient("https://proxmox.example.com:8006", TOKEN,
                      transport=FakeTransport(),
                      allowlist=("proxmox.example.com",))

    def test_insecure_tls_refused_without_explicit_allowance(self):
        with self.assertRaises(ProxmoxValidationError):
            make_client(verify_tls=False)
        client = make_client(verify_tls=False, allow_insecure=True)
        self.assertFalse(client.verify_tls)

    def test_validation_of_vmid_snapshot_and_config(self):
        client = make_client()
        for bad in (99, 1000000, "101", True):
            with self.assertRaises(ProxmoxValidationError):
                client.vm_status(None, bad)
        with self.assertRaises(ProxmoxValidationError):
            client.create_snapshot(None, 101, "bad name!")
        with self.assertRaises(ProxmoxValidationError):
            client.create_vm(None, 102, {"cipassword": "secret"})
        with self.assertRaises(ProxmoxValidationError):
            client.create_vm(None, 102, {"unknown_key": 1})
        with self.assertRaises(ProxmoxValidationError):
            client.clone_vm(None, 900, 101, "bad name")

    def test_wait_task_success_failure_timeout(self):
        replies = [
            (200, {}, b'{"data": {"status": "running"}}'),
            (200, {}, b'{"data": {"status": "stopped",'
                      b' "exitstatus": "OK"}}'),
        ]
        client = make_client(FakeTransport(replies=replies))
        status = client.wait_task(
            None, "UPID:pve1:1", timeout=10, poll_seconds=0.01,
            sleep=lambda seconds: None,
        )
        self.assertEqual(status["exitstatus"], "OK")

        replies = [(200, {}, b'{"data": {"status": "stopped",'
                              b' "exitstatus": "clone failed"}}')]
        client = make_client(FakeTransport(replies=replies))
        with self.assertRaises(ProxmoxError):
            client.wait_task(None, "UPID:pve1:1",
                             sleep=lambda seconds: None)

        clock = iter([0.0, 0.0, 100.0, 100.0])
        transport = FakeTransport(
            handler=lambda m, u, h, b: (
                200, {}, b'{"data": {"status": "running"}}'
            )
        )
        client = make_client(transport)
        with self.assertRaises(ProxmoxUnavailable):
            client.wait_task(
                None, "UPID:pve1:1", timeout=5, poll_seconds=1,
                sleep=lambda seconds: None,
                clock=lambda: next(clock, 100.0),
            )


class OperationsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "db.sqlite"
        self.transport = FakeTransport()
        self.client = make_client(self.transport)
        self.platform = Platform(self.db_path)
        self.ops = ProxmoxOperations(
            self.db_path, self.client, platform=self.platform
        )

    def tearDown(self):
        self.ops.close()
        self.platform.close()
        self.tmp.cleanup()

    def test_request_then_second_person_approval_executes(self):
        record = self.ops.request(
            "start_vm", {"vmid": 101}, requester="analyst1"
        )
        self.assertEqual(record["status"], "pending")
        self.assertEqual(self.transport.calls, [])
        with self.assertRaises(ValueError):
            self.ops.approve(record["request_id"], approver="analyst1")
        done = self.ops.approve(record["request_id"], approver="lead")
        self.assertEqual(done["status"], "executed")
        self.assertEqual(done["approver"], "lead")
        self.assertEqual(len(self.transport.calls), 1)
        self.assertTrue(
            self.transport.calls[0]["url"].endswith(
                "/qemu/101/status/start"
            )
        )
        actions = [entry["action"]
                   for entry in self.platform.list_audit()]
        self.assertIn("proxmox_requested", actions)
        self.assertIn("proxmox_approved", actions)
        self.assertIn("proxmox_executed", actions)

    def test_reject_executes_nothing(self):
        record = self.ops.request(
            "stop_vm", {"vmid": 101}, requester="analyst1"
        )
        done = self.ops.reject(
            record["request_id"], approver="lead", note="not now"
        )
        self.assertEqual(done["status"], "rejected")
        self.assertEqual(self.transport.calls, [])
        with self.assertRaises(ValueError):
            self.ops.approve(record["request_id"], approver="lead")

    def test_failed_execution_is_recorded(self):
        transport = FakeTransport(
            replies=[(500, {}, b'{"message": "boom"}')]
        )
        ops = ProxmoxOperations(
            self.db_path, make_client(transport), platform=self.platform
        )
        try:
            record = ops.request(
                "clone_vm",
                {"template_vmid": 900, "newid": 101, "name": "victim-1"},
                requester="analyst1",
            )
            done = ops.approve(record["request_id"], approver="lead")
            self.assertEqual(done["status"], "failed")
            self.assertIn("500", done["error"])
            self.assertNotIn("supersecretvalue", done["error"])
        finally:
            ops.close()

    def test_unconfigured_client_failure_recorded(self):
        ops = ProxmoxOperations(self.db_path, None)
        try:
            record = ops.request(
                "start_vm", {"vmid": 101}, requester="analyst1"
            )
            done = ops.approve(record["request_id"], approver="lead")
            self.assertEqual(done["status"], "failed")
            self.assertIn("not configured", done["error"])
            self.assertEqual(ops.health()["status"], "unavailable")
            self.assertFalse(ops.health()["mock"])
        finally:
            ops.close()

    def test_request_validation(self):
        with self.assertRaises(ProxmoxValidationError):
            self.ops.request("destroy_everything", {"vmid": 101}, "analyst1")
        with self.assertRaises(ProxmoxValidationError):
            self.ops.request(
                "start_vm", {"vmid": 101, "token": "x"}, "analyst1"
            )
        with self.assertRaises(ProxmoxValidationError):
            self.ops.request("start_vm", {}, "analyst1")
        with self.assertRaises(ProxmoxValidationError):
            self.ops.request("start_vm", {"vmid": 5}, "analyst1")

    def test_list_and_get(self):
        first = self.ops.request("start_vm", {"vmid": 101}, "analyst1")
        self.ops.request("stop_vm", {"vmid": 102}, "analyst1")
        self.assertEqual(len(self.ops.list()), 2)
        self.assertEqual(len(self.ops.list(status="pending")), 2)
        self.assertEqual(
            self.ops.get(first["request_id"])["action"], "start_vm"
        )
        self.assertIsNone(self.ops.get("PX-NOPE"))


if __name__ == "__main__":
    unittest.main()
