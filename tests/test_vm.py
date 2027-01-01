"""VM manager tests: mock lifecycle, snapshots, isolation, guest config."""

import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401
from soc.platform import Platform
from soc.vm import MockProxmox, VMManager


class VMTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "platform.db"
        self.vms = VMManager(self.db_path)

    def tearDown(self):
        self.vms.close()
        self.tmp.cleanup()


class TemplateTests(VMTestCase):
    def test_templates_labelled_with_media_note(self):
        templates = self.vms.templates()
        self.assertEqual(
            [t["template"] for t in templates],
            ["windows-victim", "linux-victim", "monitor", "blue-team"],
        )
        for template in templates:
            self.assertTrue(template["mock"])
            self.assertIn("official vendor media", template["note"])
            for field in ("cpu_cores", "memory_mb", "disk_gb", "os"):
                self.assertIn(field, template)
        self.assertTrue(MockProxmox.mock)
        self.assertEqual(MockProxmox().status()["status"], "not_connected")
        self.assertTrue(self.vms.mock)


class LifecycleTests(VMTestCase):
    def test_create_start_stop_delete_state_machine(self):
        vm = self.vms.create_vm(
            {"name": "demo-windows-victim", "template": "windows-victim",
             "instance_id": "PTI-01", "synthetic": True},
            actor="analyst",
        )
        self.assertEqual(vm["state"], "stopped")
        self.assertTrue(vm["mock"])
        self.assertEqual(vm["cpu_cores"], 4)
        self.assertEqual(vm["role"], "victim")
        self.assertEqual(self.vms.get_vm(vm["vm_id"])["name"],
                         "demo-windows-victim")
        self.assertEqual(len(self.vms.list_vms("PTI-01")), 1)
        self.assertEqual(self.vms.list_vms("PTI-99"), [])
        self.assertIsNone(self.vms.get_vm("VM-MISSING"))

        with self.assertRaises(ValueError):
            self.vms.stop_vm(vm["vm_id"], "analyst")
        started = self.vms.start_vm(vm["vm_id"], "analyst")
        self.assertEqual(started["state"], "running")
        with self.assertRaises(ValueError):
            self.vms.start_vm(vm["vm_id"], "analyst")
        with self.assertRaises(ValueError):
            self.vms.delete_vm(vm["vm_id"], "analyst")
        stopped = self.vms.stop_vm(vm["vm_id"], "analyst")
        self.assertEqual(stopped["state"], "stopped")
        deleted = self.vms.delete_vm(vm["vm_id"], "analyst")
        self.assertTrue(deleted["deleted"])
        self.assertIsNone(self.vms.get_vm(vm["vm_id"]))

    def test_custom_vm_and_resource_validation(self):
        vm = self.vms.create_vm({
            "name": "custom-monitor", "role": "monitor", "os": "Linux",
            "cpu_cores": 2, "memory_mb": 2048, "disk_gb": 30,
        })
        self.assertEqual(vm["template"], None)
        self.assertEqual(vm["memory_mb"], 2048)
        for spec in (
            {"name": "bad-cpu", "cpu_cores": 0},
            {"name": "bad-cpu2", "cpu_cores": 99},
            {"name": "bad-mem", "memory_mb": 128},
            {"name": "bad-disk", "disk_gb": 2},
            {"name": "bad-template", "template": "nope"},
            {"name": "custom-monitor"},  # duplicate name in instance
            {"role": "victim"},  # custom VM without a name
        ):
            with self.assertRaises(ValueError, msg=str(spec)):
                self.vms.create_vm(spec)

    def test_vm_actions_audited_in_platform_table(self):
        vm = self.vms.create_vm(
            {"name": "audited-vm", "template": "linux-victim"}, "analyst"
        )
        self.vms.start_vm(vm["vm_id"], "analyst")
        platform = Platform(self.db_path)
        try:
            actions = [e["action"] for e in platform.list_audit()]
        finally:
            platform.close()
        self.assertIn("vm_create", actions)
        self.assertIn("vm_start", actions)


class SnapshotTests(VMTestCase):
    def test_snapshot_restore_stopped_and_forced(self):
        vm = self.vms.create_vm(
            {"name": "snap-vm", "template": "windows-victim"}, "analyst"
        )
        snapshot = self.vms.create_snapshot(
            vm["vm_id"], "clean-baseline", "analyst"
        )
        self.assertTrue(snapshot["mock"])
        self.assertEqual(
            [s["name"] for s in self.vms.list_snapshots(vm["vm_id"])],
            ["clean-baseline"],
        )
        with self.assertRaises(ValueError):
            self.vms.create_snapshot(vm["vm_id"], "clean-baseline", "analyst")

        restored = self.vms.restore_snapshot(
            vm["vm_id"], snapshot["snapshot_id"], "analyst"
        )
        self.assertTrue(restored["restored"])
        self.assertFalse(restored["forced"])
        self.assertEqual(restored["state"], "stopped")

        self.vms.start_vm(vm["vm_id"], "analyst")
        forced = self.vms.restore_snapshot(
            vm["vm_id"], snapshot["snapshot_id"], "analyst"
        )
        self.assertTrue(forced["forced"])
        self.assertEqual(forced["state"], "stopped")

        with self.assertRaises(ValueError):
            self.vms.restore_snapshot(vm["vm_id"], "SNAP-MISSING", "analyst")
        with self.assertRaises(ValueError):
            self.vms.list_snapshots("VM-MISSING")


class IsolationAndConfigTests(VMTestCase):
    def test_isolation_check_pass_and_fail(self):
        vm = self.vms.create_vm(
            {"name": "iso-vm", "template": "windows-victim"}, "analyst"
        )
        before = self.vms.isolation_check(vm["vm_id"])
        self.assertFalse(before["passed"])
        snapshot_check = next(
            c for c in before["checks"] if c["name"] == "snapshot_exists"
        )
        self.assertFalse(snapshot_check["passed"])

        self.vms.create_snapshot(vm["vm_id"], "clean-baseline", "analyst")
        after = self.vms.isolation_check(vm["vm_id"])
        self.assertTrue(after["passed"])
        self.assertTrue(after["isolated"])
        self.assertEqual(
            {c["name"] for c in after["checks"]},
            {"segment_assigned", "no_host_sharing", "snapshot_exists",
             "monitoring_agent_configured", "no_external_network"},
        )

        risky = self.vms.create_vm(
            {"name": "risky-vm", "template": "linux-victim",
             "host_sharing": True, "external_network": True,
             "monitoring_agent": False},
            "analyst",
        )
        self.vms.create_snapshot(risky["vm_id"], "baseline", "analyst")
        result = self.vms.isolation_check(risky["vm_id"])
        self.assertFalse(result["passed"])
        failed = {c["name"] for c in result["checks"] if not c["passed"]}
        self.assertEqual(
            failed,
            {"no_host_sharing", "monitoring_agent_configured",
             "no_external_network"},
        )

    def test_guest_config_placeholders_no_secrets(self):
        vm = self.vms.create_vm(
            {"name": "cfg-victim", "template": "windows-victim"}, "analyst"
        )
        config = self.vms.guest_config(vm["vm_id"])
        self.assertIn("MONITOR-ADDRESS-PLACEHOLDER", config)
        self.assertIn("Sysmon", config)
        self.assertIn("cfg-victim", config)
        self.assertNotIn("192.0.2", config)
        self.assertNotIn("password=", config.lower().replace(" ", ""))
        linux = self.vms.create_vm(
            {"name": "cfg-linux", "template": "linux-victim"}, "analyst"
        )
        self.assertIn("auditd", self.vms.guest_config(linux["vm_id"]))
        with self.assertRaises(ValueError):
            self.vms.guest_config("VM-MISSING")


if __name__ == "__main__":
    unittest.main()
