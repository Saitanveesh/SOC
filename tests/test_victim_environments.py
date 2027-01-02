"""Victim environment catalogue and Proxmox lifecycle/mock.

Templates only: no hypervisor, no network. The mock client is
labelled and reports itself disconnected; the real client is
exercised through a fake transport.
"""

import copy
import json
import tempfile
import unittest
from pathlib import Path

import helpers
from soc.profiles import (
    ENVIRONMENT_TYPES,
    load_vm_profiles,
    load_workstation_template,
    validate_environment_definition,
    validate_victim_environment_catalogue,
    victim_environment_catalogue,
)
from soc.proxmox import (
    MockProxmoxClient,
    ProxmoxClient,
    ProxmoxError,
    ProxmoxNotFound,
    ProxmoxOperations,
    ProxmoxValidationError,
)

ROOT = helpers.ROOT
TEMPLATES = ROOT / "automation/templates"
VM_PROFILES = TEMPLATES / "vm-profiles"


def catalogue_profiles():
    return load_vm_profiles(VM_PROFILES)


def by_id(profiles):
    return {p["profile_id"]: p for p in profiles}


class CatalogueTests(unittest.TestCase):
    def test_catalogue_has_every_environment_type(self):
        catalogue = victim_environment_catalogue()
        self.assertEqual(catalogue["counts"]["environments"], 8)
        self.assertEqual(catalogue["counts"]["environment_types"], 8)
        self.assertEqual(
            {e["environment_type"] for e in catalogue["environments"]},
            set(ENVIRONMENT_TYPES))
        self.assertEqual(catalogue["segments"], {"exercise": 8})
        self.assertEqual(catalogue["status"], "template_only")
        self.assertFalse(catalogue["deployed"])
        self.assertTrue(catalogue["physical_dependencies"])
        json.dumps(catalogue)  # server wiring needs JSON-ready data

    def test_media_is_configure_slots_only(self):
        catalogue = victim_environment_catalogue()
        self.assertEqual(
            catalogue["counts"]["media_configure_required"], 8)
        for env in catalogue["environments"]:
            self.assertEqual(env["official_media"], {
                "source": "CONFIGURE", "filename": "CONFIGURE",
                "sha256": "CONFIGURE"})
            self.assertEqual(env["media_status"], "configure_required")
            self.assertFalse(env["deployed"])
            for agent in env["endpoint_agents"]:
                self.assertEqual(agent["sha256"], "CONFIGURE")
                self.assertTrue(agent["verify"])

    def test_endpoint_agents_match_os_and_segment_assignment(self):
        for env in victim_environment_catalogue()["environments"]:
            names = [a["name"] for a in env["endpoint_agents"]]
            self.assertIn("wazuh-agent", names)
            self.assertIn("qemu-guest-agent", names)
            if "windows" in env["os"].lower():
                self.assertIn("sysmon", names)
                self.assertNotIn("auditd", names)
            else:
                self.assertIn("auditd", names)
                self.assertNotIn("sysmon", names)
            assignment = env["network_assignment"]
            self.assertEqual(assignment["segment"], "exercise")
            for denied in ("internet", "campus", "management", "soc"):
                self.assertIn(denied, assignment["denied"])
            self.assertFalse(env["isolation"]["external_network"])
            self.assertFalse(env["isolation"]["host_sharing"])
            for service in env["services"]:
                self.assertFalse(service["external_access"])

    def test_fictional_people_documents_and_shares(self):
        catalogue = victim_environment_catalogue()
        workstation = catalogue["workstation"]
        self.assertEqual(catalogue["counts"]["fictional_users"], 3)
        self.assertGreaterEqual(
            catalogue["counts"]["document_templates"], 4)
        for user in workstation["fictional_users"]:
            self.assertTrue(user["fictional"])
            self.assertTrue(user["email"].endswith(".example"))
        for doc in workstation["document_templates"]:
            self.assertTrue(doc["fictional"])
            self.assertIn("fictional", doc["label"].lower())
        envs = by_id(catalogue["environments"])
        self.assertTrue(envs["active-directory-lab"]["fictional_groups"])
        self.assertTrue(envs["file-server"]["shared_folders"])
        self.assertTrue(
            envs["employee-workstation"]["document_templates"])
        self.assertIn("employee-workstation",
                      workstation["environment_profile_ids"])

    def test_dependencies_exist_and_build_order_is_acyclic(self):
        profiles = catalogue_profiles()
        workstation = load_workstation_template(
            TEMPLATES / "workstation/employee-template.json")
        self.assertEqual(
            validate_victim_environment_catalogue(profiles, workstation),
            [])
        envs = by_id(profiles)
        self.assertEqual(envs["internal-dns-server"]["dependencies"], [])
        self.assertIn("active-directory-lab",
                      envs["employee-workstation"]["dependencies"])

    def test_validation_refuses_unsafe_definitions(self):
        profiles = catalogue_profiles()
        base = copy.deepcopy(by_id(profiles)["employee-workstation"])
        self.assertEqual(validate_environment_definition(base), [])

        def errors(mutator):
            profile = copy.deepcopy(base)
            mutator(profile)
            return validate_environment_definition(profile)

        self.assertTrue(errors(
            lambda p: p.update(network_segment="soc")))
        self.assertTrue(errors(
            lambda p: p["network_assignment"].update(segment="soc")))
        self.assertTrue(errors(
            lambda p: p["network_assignment"].update(
                denied=["internet"])))
        self.assertTrue(errors(
            lambda p: p.update(environment_type="mainframe")))
        self.assertTrue(errors(lambda p: p.pop("endpoint_agents")))
        self.assertTrue(errors(
            lambda p: p["endpoint_agents"].__setitem__(
                0, {**p["endpoint_agents"][0], "name": "auditd"})))
        self.assertTrue(errors(
            lambda p: p["services"][0].update(external_access=True)))
        self.assertTrue(errors(
            lambda p: p["fictional_users"][0].update(
                email="real@college.edu")))
        self.assertTrue(errors(
            lambda p: p["document_templates"][0].update(
                fictional=False)))
        self.assertTrue(errors(
            lambda p: p.update(dependencies=["employee-workstation"])))
        self.assertTrue(errors(
            lambda p: p["recovery"].update(
                baseline_snapshot="whenever")))

    def test_catalogue_validation_catches_missing_and_cycles(self):
        profiles = catalogue_profiles()
        missing = [p for p in profiles
                   if p["environment_type"] != "internal_dns"]
        errors = validate_victim_environment_catalogue(missing)
        self.assertTrue(any("internal_dns" in e for e in errors))

        cyclic = copy.deepcopy(profiles)
        envs = by_id(cyclic)
        envs["internal-dns-server"]["dependencies"] = [
            "employee-workstation"]
        errors = validate_victim_environment_catalogue(cyclic)
        self.assertTrue(any("cycle" in e.lower() for e in errors))

        unknown = copy.deepcopy(profiles)
        by_id(unknown)["ubuntu-victim"]["dependencies"] = ["nope-vm"]
        errors = validate_victim_environment_catalogue(unknown)
        self.assertTrue(any("nope-vm" in e for e in errors))


class FakeTransport:
    def __init__(self, handler=None):
        self.calls = []
        self.handler = handler

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, body))
        if self.handler:
            return self.handler(method, url, headers, body)
        return 200, {}, b'{"data": "UPID:pve1:0001"}'


def make_client(transport=None):
    return ProxmoxClient(
        "https://192.168.50.10:8006", "user@pam!soc=secretvalue",
        node="pve1", transport=transport or FakeTransport())


class RealClientLifecycleTests(unittest.TestCase):
    def test_lifecycle_and_config_update_endpoints(self):
        transport = FakeTransport()
        client = make_client(transport)
        client.reboot_vm(None, 101)
        client.suspend_vm(None, 101)
        client.resume_vm(None, 101)
        client.update_vm_config(None, 101, {"cores": 4, "memory": 8192})
        calls = [(m, u.split("/api2/json")[1])
                 for m, u, _ in transport.calls]
        self.assertEqual(calls, [
            ("POST", "/nodes/pve1/qemu/101/status/reboot"),
            ("POST", "/nodes/pve1/qemu/101/status/suspend"),
            ("POST", "/nodes/pve1/qemu/101/status/resume"),
            ("PUT", "/nodes/pve1/qemu/101/config"),
        ])
        # Network changes are refused locally, nothing is sent.
        with self.assertRaises(ProxmoxValidationError):
            client.update_vm_config(None, 101, {"net0": "virtio,bridge=x"})
        self.assertEqual(len(transport.calls), 4)

    def test_health_connection_state_explicit(self):
        def down(method, url, headers, body):
            raise ConnectionError("refused")

        health = make_client(FakeTransport(down)).health()
        self.assertEqual(health["status"], "down")
        self.assertFalse(health["connected"])
        self.assertEqual(health["connection_state"], "disconnected")

        transport = FakeTransport(
            lambda m, u, h, b: (200, {}, b'{"data": {"release": "8"}}'))
        health = make_client(transport).health()
        self.assertTrue(health["connected"])
        self.assertEqual(health["connection_state"], "connected")

    def test_vm_resources_health_and_recovery_plan(self):
        def handler(method, url, headers, body):
            if url.endswith("/snapshot"):
                return 200, {}, json.dumps({"data": [
                    {"name": "clean-install"},
                    {"name": "training-baseline"},
                    {"name": "current"},
                ]}).encode()
            return 200, {}, json.dumps({"data": {
                "status": "running", "name": "victim-1", "cpus": 4,
                "cpu": 0.25, "maxmem": 8192 * 1024 * 1024,
                "mem": 1024 * 1024 * 1024,
                "maxdisk": 80 * 1024 ** 3, "uptime": 3600,
            }}).encode()

        client = make_client(FakeTransport(handler))
        resources = client.vm_resources(None, 101)
        self.assertEqual(resources["state"], "running")
        self.assertEqual(resources["cpu_cores"], 4)
        self.assertEqual(resources["memory_mb"], 8192)
        self.assertEqual(resources["disk_gb"], 80.0)
        health = client.vm_health(None, 101)
        self.assertEqual(health["status"], "healthy")
        self.assertEqual(health["connection_state"], "connected")
        plan = client.recovery_plan(None, 101, "training-baseline")
        self.assertTrue(plan["snapshot_available"])
        self.assertTrue(plan["requires_approval"])
        plan = client.recovery_plan(None, 101, "missing-snap")
        self.assertFalse(plan["snapshot_available"])

    def test_vm_health_disconnected_never_healthy(self):
        def down(method, url, headers, body):
            raise ConnectionError("refused")

        health = make_client(FakeTransport(down)).vm_health(None, 101)
        self.assertEqual(health["status"], "unavailable")
        self.assertEqual(health["connection_state"], "disconnected")
        self.assertFalse(health["connected"])


class OperationsLifecycleTests(unittest.TestCase):
    def test_new_actions_are_approval_gated(self):
        with tempfile.TemporaryDirectory() as tmp:
            transport = FakeTransport()
            ops = ProxmoxOperations(
                Path(tmp) / "db.sqlite", make_client(transport))
            try:
                for action, params in (
                    ("reboot_vm", {"vmid": 101}),
                    ("suspend_vm", {"vmid": 101}),
                    ("resume_vm", {"vmid": 101}),
                    ("update_vm_config",
                     {"vmid": 101, "config": {"cores": 2}}),
                ):
                    record = ops.request(action, params, "analyst1")
                    self.assertEqual(record["status"], "pending")
                    with self.assertRaises(ValueError):
                        ops.approve(record["request_id"], "analyst1")
                    done = ops.approve(record["request_id"], "lead")
                    self.assertEqual(done["status"], "executed")
                self.assertEqual(len(transport.calls), 4)
                with self.assertRaises(ProxmoxValidationError):
                    ops.request(
                        "update_vm_config",
                        {"vmid": 101, "config": {"net0": "virtio"}},
                        "analyst1")
            finally:
                ops.close()

    def test_unconfigured_health_and_recovery_disconnected(self):
        with tempfile.TemporaryDirectory() as tmp:
            ops = ProxmoxOperations(Path(tmp) / "db.sqlite", None)
            try:
                health = ops.health()
                self.assertEqual(health["connection_state"],
                                 "disconnected")
                self.assertFalse(health["connected"])
                self.assertFalse(health["configured"])
                vm_health = ops.vm_health(None, 101)
                self.assertEqual(vm_health["connection_state"],
                                 "disconnected")
                plan = ops.recovery_plan(None, 101, "training-baseline")
                self.assertFalse(plan["snapshot_available"])
                self.assertEqual(plan["connection_state"],
                                 "disconnected")
            finally:
                ops.close()

    def test_request_ids_unique(self):
        with tempfile.TemporaryDirectory() as tmp:
            ops = ProxmoxOperations(Path(tmp) / "db.sqlite", None)
            try:
                ids = {
                    ops.request("start_vm", {"vmid": 100 + i},
                                "analyst1")["request_id"]
                    for i in range(50)
                }
                self.assertEqual(len(ids), 50)
            finally:
                ops.close()


class MockClientTests(unittest.TestCase):
    def setUp(self):
        self.mock = MockProxmoxClient()
        self.mock.create_vm(None, 101, {
            "name": "victim-1", "cores": 4, "memory": 8192})
        self.mock.create_vm(None, 102, {
            "name": "victim-2", "cores": 2, "memory": 4096})

    def test_health_explicitly_disconnected_and_labelled(self):
        health = self.mock.health()
        self.assertTrue(health["mock"])
        self.assertFalse(health["connected"])
        self.assertEqual(health["connection_state"], "disconnected")
        self.assertEqual(health["status"], "not_connected")
        vm_health = self.mock.vm_health(None, 101)
        self.assertEqual(vm_health["connection_state"], "disconnected")
        self.assertNotEqual(vm_health["status"], "healthy")

    def test_lifecycle_transitions_enforced(self):
        self.assertEqual(self.mock.vm_status(None, 101)["status"],
                         "stopped")
        with self.assertRaises(ProxmoxError):
            self.mock.shutdown_vm(None, 101)
        self.mock.start_vm(None, 101)
        with self.assertRaises(ProxmoxError):
            self.mock.start_vm(None, 101)
        with self.assertRaises(ProxmoxError):
            self.mock.delete_vm(None, 101)
        self.mock.suspend_vm(None, 101)
        self.mock.resume_vm(None, 101)
        self.mock.reboot_vm(None, 101)
        self.mock.shutdown_vm(None, 101)
        resources = self.mock.vm_resources(None, 101)
        self.assertEqual(resources["cpu_cores"], 4)
        self.assertEqual(resources["memory_mb"], 8192)
        self.assertTrue(resources["mock"])
        self.mock.update_vm_config(None, 101, {"memory": 4096})
        self.assertEqual(
            self.mock.vm_resources(None, 101)["memory_mb"], 4096)
        with self.assertRaises(ProxmoxValidationError):
            self.mock.update_vm_config(None, 101, {"net0": "virtio"})
        self.assertTrue(self.mock.delete_vm(None, 101)["deleted"])
        with self.assertRaises(ProxmoxNotFound):
            self.mock.vm_status(None, 101)

    def test_clone_and_duplicate_refusals(self):
        clone = self.mock.clone_vm(None, 101, 103, "victim-3")
        self.assertEqual(clone["status"], "stopped")
        with self.assertRaises(ProxmoxValidationError):
            self.mock.create_vm(None, 103, {"name": "other"})
        with self.assertRaises(ProxmoxValidationError):
            self.mock.create_vm(None, 104, {"name": "victim-3"})

    def test_snapshot_ids_never_collide(self):
        first = self.mock.create_snapshot(None, 101, "training-baseline")
        # Same name on another VM: allowed, different id.
        second = self.mock.create_snapshot(None, 102, "training-baseline")
        self.assertNotEqual(first["snapshot_id"], second["snapshot_id"])
        # Duplicate name on the same VM is refused.
        with self.assertRaises(ProxmoxValidationError):
            self.mock.create_snapshot(None, 101, "training-baseline")
        # Delete and re-create: a fresh id, never the old one.
        self.mock.delete_snapshot(None, 101, "training-baseline")
        third = self.mock.create_snapshot(None, 101, "training-baseline")
        self.assertNotIn(third["snapshot_id"],
                         {first["snapshot_id"], second["snapshot_id"]})
        plan = self.mock.recovery_plan(None, 101, "training-baseline")
        self.assertTrue(plan["snapshot_available"])
        self.assertTrue(plan["mock"])
        self.mock.start_vm(None, 101)
        restored = self.mock.rollback_snapshot(
            None, 101, "training-baseline")
        self.assertTrue(restored["restored"])
        self.assertEqual(restored["status"], "stopped")
        with self.assertRaises(ProxmoxNotFound):
            self.mock.rollback_snapshot(None, 101, "missing")


if __name__ == "__main__":
    unittest.main()
