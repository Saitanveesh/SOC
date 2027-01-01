"""Configuration validation tests (simulated; no lab hardware)."""

import tempfile
import unittest
from pathlib import Path

import helpers
from soc.config import ConfigError, load_config, validate_config


class ValidConfigTests(unittest.TestCase):
    def test_fictional_example_passes_strict_validation(self):
        self.assertEqual(validate_config(helpers.fictional_config()), [])

    def test_placeholder_example_passes_template_mode(self):
        data = helpers.load_json("config/lab.example.json")
        self.assertEqual(validate_config(data, strict=False), [])

    def test_placeholder_example_fails_strict_mode_with_clear_errors(self):
        data = helpers.load_json("config/lab.example.json")
        errors = validate_config(data)
        self.assertTrue(errors)
        self.assertTrue(any("roles.attacker.host" in e for e in errors))
        self.assertTrue(any("must not be empty" in e for e in errors))

    def test_load_config_reads_fictional_example(self):
        config = load_config(helpers.ROOT / "config/lab.fictional.example.json")
        self.assertEqual(config["instance_id"], "PTI-01")


class InvalidConfigTests(unittest.TestCase):
    def assert_invalid(self, mutator, fragment, strict=True):
        errors = validate_config(helpers.mutated_config(mutator), strict=strict)
        self.assertTrue(
            any(fragment in error for error in errors),
            f"expected an error containing {fragment!r}, got {errors}",
        )

    def test_missing_section(self):
        self.assert_invalid(lambda c: c.pop("network"), "network")

    def test_unknown_field_is_reported(self):
        self.assert_invalid(
            lambda c: c["network"].update(exercise_subnett=""), "unknown field"
        )

    def test_bad_instance_id(self):
        self.assert_invalid(
            lambda c: c.update(instance_id="my lab!"), "instance_id"
        )

    def test_deployed_status_rejected_in_foundation_phase(self):
        self.assert_invalid(
            lambda c: c.update(deployment_status="deployed"), "planned"
        )

    def test_invalid_ip_address(self):
        self.assert_invalid(
            lambda c: c["roles"]["attacker"].update(address="999.1.1.1"),
            "not a valid IP address",
        )

    def test_duplicate_role_addresses(self):
        self.assert_invalid(
            lambda c: c["roles"]["victim"].update(
                address=c["roles"]["attacker"]["address"]
            ),
            "same address",
        )

    def test_overlapping_subnets(self):
        self.assert_invalid(
            lambda c: c["network"].update(
                management_subnet=c["network"]["exercise_subnet"]
            ),
            "overlap",
        )

    def test_bad_subnet(self):
        self.assert_invalid(
            lambda c: c["network"].update(exercise_subnet="not-a-subnet"),
            "not a valid subnet",
        )

    def test_bad_media_checksum(self):
        self.assert_invalid(
            lambda c: c["training_target"].update(media_checksum="abc"),
            "SHA-256",
        )

    def test_unknown_monitoring_tool(self):
        self.assert_invalid(
            lambda c: c["monitoring"].update(tools=["wazuh", "suricata", "magic"]),
            "not a known tool",
        )

    def test_wazuh_and_suricata_required(self):
        self.assert_invalid(
            lambda c: c["monitoring"].update(tools=["sysmon"]), "must include"
        )

    def test_vm_memory_too_small(self):
        self.assert_invalid(
            lambda c: c["virtualization"]["victim_vm"].update(memory_mb=128),
            "at least 1024",
        )

    def test_wrong_types(self):
        self.assert_invalid(
            lambda c: c["safety"].update(faculty_approval="yes"),
            "must be true or false",
        )
        self.assert_invalid(
            lambda c: c["monitoring"].update(event_retention_days=True),
            "whole number",
        )

    def test_non_object_config(self):
        self.assertTrue(validate_config(["not", "an", "object"]))


class SafetyInvariantTests(unittest.TestCase):
    """Invariants hold even in template mode."""

    def assert_invariant(self, mutator, fragment):
        for strict in (True, False):
            errors = validate_config(
                helpers.mutated_config(mutator), strict=strict
            )
            self.assertTrue(
                any(fragment in error for error in errors),
                f"strict={strict}: expected {fragment!r} in {errors}",
            )

    def test_external_connectivity_never_allowed(self):
        self.assert_invariant(
            lambda c: c["network"].update(external_connectivity_allowed=True),
            "isolated",
        )

    def test_ai_external_api_never_allowed(self):
        self.assert_invariant(
            lambda c: c["ai"].update(external_api_allowed=True), "external API"
        )

    def test_ai_live_actions_never_allowed(self):
        self.assert_invariant(
            lambda c: c["ai"].update(live_actions_allowed=True), "live lab"
        )

    def test_ai_mode_must_be_synthetic_only(self):
        self.assert_invariant(
            lambda c: c["ai"].update(mode="live"), "synthetic_only"
        )

    def test_human_approval_always_required(self):
        self.assert_invariant(
            lambda c: c["ai"].update(require_human_approval=False),
            "human must approve",
        )

    def test_snapshot_always_required(self):
        self.assert_invariant(
            lambda c: c["virtualization"]["victim_vm"].update(
                snapshot_required=False
            ),
            "snapshot is required",
        )

    def test_password_fields_rejected_anywhere(self):
        self.assert_invariant(
            lambda c: c["roles"]["victim"].update(password="hunter2"),
            "never be stored",
        )


class LoadConfigFailureTests(unittest.TestCase):
    def test_missing_file_gives_clear_error(self):
        with self.assertRaises(ConfigError) as caught:
            load_config(helpers.ROOT / "config/does-not-exist.json")
        self.assertIn("not found", str(caught.exception))

    def test_invalid_json_gives_clear_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "broken.json"
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ConfigError) as caught:
                load_config(path)
            self.assertIn("not valid JSON", str(caught.exception))

    def test_invalid_content_lists_all_problems(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.json"
            path.write_text("{}", encoding="utf-8")
            with self.assertRaises(ConfigError) as caught:
                load_config(path)
            self.assertGreater(len(caught.exception.errors), 3)


class NetworkConsistencyTests(unittest.TestCase):
    """Review fixes: addresses must sit in their role's network."""

    def test_role_address_in_wrong_network_rejected(self):
        config = helpers.mutated_config(
            lambda c: c["roles"]["victim"].update(address="198.51.100.20")
        )
        errors = validate_config(config)
        self.assertTrue(any("not inside the exercise" in e for e in errors))

    def test_monitor_address_must_be_management(self):
        config = helpers.mutated_config(
            lambda c: c["roles"]["monitor"].update(
                management_address="192.0.2.30"
            )
        )
        errors = validate_config(config)
        self.assertTrue(any("not inside the management" in e for e in errors))

    def test_subnet_must_be_network_address(self):
        config = helpers.mutated_config(
            lambda c: c["network"].update(exercise_subnet="192.0.2.10/24")
        )
        errors = validate_config(config)
        self.assertTrue(any("network address" in e for e in errors))

    def test_time_server_must_be_an_address(self):
        config = helpers.mutated_config(
            lambda c: c["network"].update(internal_time_server="time-server")
        )
        errors = validate_config(config)
        self.assertTrue(any("internal_time_server" in e for e in errors))

    def test_mirror_source_and_destination_must_differ(self):
        config = helpers.mutated_config(
            lambda c: c["network"].update(
                mirror_destination=c["network"]["mirror_source"]
            )
        )
        errors = validate_config(config)
        self.assertTrue(any("mirror_destination" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
