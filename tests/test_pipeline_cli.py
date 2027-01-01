"""End-to-end CLI pipeline tests on synthetic sample logs."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import helpers
from soc.cli import main

SAMPLES = helpers.ROOT / "monitoring" / "samples"
ROLE_MAP = str(SAMPLES / "role-map.example.json")


def run_cli(argv):
    output = io.StringIO()
    with redirect_stdout(output):
        code = main(argv)
    return code, output.getvalue()


class PipelineCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "events.db")

    def tearDown(self):
        self.tmp.cleanup()

    def import_sample(self, log_format, filename):
        return run_cli(
            [
                "import-logs",
                "--format", log_format,
                "--db", self.db,
                "--instance", "PTI-01",
                "--exercise", "EX-SYN-001",
                "--role-map", ROLE_MAP,
                "--synthetic",
                str(SAMPLES / filename),
            ]
        )

    def test_import_list_stats_and_reimport_duplicates(self):
        code, output = self.import_sample("wazuh", "wazuh.synthetic.jsonl")
        self.assertEqual(code, 0)
        self.assertIn("imported 6, duplicates 1, rejected 0", output)
        code, output = self.import_sample("suricata", "suricata.synthetic.jsonl")
        self.assertEqual(code, 0)
        self.assertIn("imported 6, duplicates 1, rejected 0", output)
        code, output = self.import_sample("sysmon", "sysmon.synthetic.jsonl")
        self.assertEqual(code, 0)
        self.assertIn("imported 5, duplicates 0, rejected 0", output)

        code, output = run_cli(["stats", "--db", self.db])
        self.assertEqual(code, 0)
        stats = json.loads(output)
        self.assertEqual(stats["total_events"], 17)
        self.assertEqual(stats["by_source"]["sysmon"], 5)

        code, output = run_cli(
            ["list-events", "--db", self.db, "--min-severity", "high"]
        )
        self.assertEqual(code, 0)
        records = json.loads(output)
        self.assertTrue(records)
        self.assertTrue(
            all(r["severity"] in ("high", "critical") for r in records)
        )

        # Importing the same file again: everything is a duplicate.
        code, output = self.import_sample("wazuh", "wazuh.synthetic.jsonl")
        self.assertEqual(code, 0)
        self.assertIn("imported 0, duplicates 7, rejected 0", output)

    def test_import_rejected_entries_exit_1(self):
        bad = Path(self.tmp.name) / "bad.jsonl"
        bad.write_text("{not json\n", encoding="utf-8")
        code, output = run_cli(
            [
                "import-logs", "--format", "wazuh", "--db", self.db,
                "--instance", "PTI-01", "--exercise", "EX-SYN-001",
                str(bad),
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("rejected 1", output)

    def test_import_missing_file_exit_2(self):
        code, _ = run_cli(
            [
                "import-logs", "--format", "wazuh", "--db", self.db,
                "--instance", "PTI-01", "--exercise", "EX-SYN-001",
                str(Path(self.tmp.name) / "nope.jsonl"),
            ]
        )
        self.assertEqual(code, 2)

    def test_incident_flow_through_cli(self):
        self.import_sample("wazuh", "wazuh.synthetic.jsonl")
        code, output = run_cli(
            ["list-events", "--db", self.db, "--kind", "security_alert"]
        )
        alert_id = json.loads(output)[0]["alert_id"]
        code, output = run_cli(
            [
                "incidents", "create", "--db", self.db,
                "--id", "INC-SYN-001", "--exercise", "EX-SYN-001",
                "--instance", "PTI-01", "--alert", alert_id,
                "--summary", "Investigate synthetic failures",
                "--synthetic",
            ]
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output)["status"], "open")
        code, output = run_cli(
            [
                "incidents", "update", "--db", self.db,
                "--id", "INC-SYN-001", "--status", "resolved",
                "--resolution", "Synthetic fix applied and retested",
            ]
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output)["status"], "resolved")
        code, output = run_cli(["incidents", "list", "--db", self.db])
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(output)), 1)

    def test_incident_for_missing_alert_exit_1(self):
        code, output = run_cli(
            [
                "incidents", "create", "--db", self.db,
                "--id", "INC-SYN-001", "--exercise", "EX-SYN-001",
                "--instance", "PTI-01", "--alert", "ALERT-MISSING",
                "--summary", "No such alert",
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("not in the store", output)


if __name__ == "__main__":
    unittest.main()
