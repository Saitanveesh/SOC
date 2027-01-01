"""Capacity benchmark tests with tiny simulated scales."""

import importlib.util
import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import helpers  # noqa: F401  (sets up sys.path)
from soc.monitoring import validate_record

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "capacity_test", ROOT / "benchmarks" / "capacity_test.py"
)
capacity = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(capacity)


class GenerateRecordsTests(unittest.TestCase):
    def test_count_formula_and_mix(self):
        records = capacity.generate_records(2, 10, 3)
        self.assertEqual(len(records), 2 * 10 * 3)
        sources = {record["source"] for record in records}
        self.assertEqual(sources, {"wazuh", "suricata", "sysmon"})
        kinds = {record["kind"] for record in records}
        self.assertEqual(kinds, {"endpoint_event", "network_event"})
        self.assertTrue(all(r["synthetic"] for r in records))
        self.assertEqual(
            len({r["event_id"] for r in records}), len(records)
        )

    def test_records_pass_monitoring_validation(self):
        for record in capacity.generate_records(3, 7, 2):
            self.assertEqual(validate_record(record), [], record)

    def test_deterministic(self):
        self.assertEqual(
            capacity.generate_records(2, 5, 2),
            capacity.generate_records(2, 5, 2),
        )

    def test_invalid_parameters(self):
        for args in ((0, 20, 10), (1, 0, 10), (1, 20, 0), (1.5, 20, 10),
                     (True, 20, 10)):
            with self.assertRaises(ValueError):
                capacity.generate_records(*args)


class RunCapacityTests(unittest.TestCase):
    def test_tiny_scales(self):
        report = capacity.run_capacity(
            scales=(1, 2),
            events_per_workstation_per_minute=10,
            simulated_minutes=2,
        )
        self.assertEqual(report["label"], "SIMULATED")
        assumptions = report["assumptions"]
        self.assertEqual(assumptions["workstations_scales"], [1, 2])
        self.assertEqual(
            assumptions["events_per_workstation_per_minute"], 10
        )
        self.assertEqual(assumptions["simulated_minutes"], 2)
        self.assertIn("SIMULATED", assumptions["note"])
        self.assertEqual(len(report["results"]), 2)
        small, bigger = report["results"]
        self.assertEqual(small["events"], 20)
        self.assertEqual(bigger["events"], 40)
        for row in report["results"]:
            self.assertEqual(row["label"], "SIMULATED")
            self.assertEqual(row["imported"], row["events"])
            self.assertEqual(row["duplicates"], 0)
            self.assertEqual(row["rejected"], 0)
            self.assertGreater(row["insert_events_per_second"], 0)
            self.assertGreaterEqual(row["correlation_alerts"], 0)
            self.assertEqual(
                row["correlation_records"],
                min(row["events"], row["correlation_sample_cap"]),
            )
            self.assertGreaterEqual(row["query_ms_mean"], 0)
            self.assertGreaterEqual(row["stats_ms"], 0)
            self.assertGreater(row["db_size_bytes"], 0)
            self.assertGreaterEqual(row["tracemalloc_peak_bytes"], 0)
            self.assertGreaterEqual(
                row["total_events_stored"], row["events"]
            )

    def test_invalid_scales(self):
        with self.assertRaises(ValueError):
            capacity.run_capacity(scales=())
        with self.assertRaises(ValueError):
            capacity.run_capacity(scales=(1, 1))
        with self.assertRaises(ValueError):
            capacity.run_capacity(scales=(0,))

    def test_format_table_labels_simulated(self):
        report = capacity.run_capacity(
            scales=(1,),
            events_per_workstation_per_minute=5,
            simulated_minutes=1,
        )
        table = capacity.format_table(report)
        self.assertIn("SIMULATED", table)
        self.assertIn("Assumption", table)

    def test_main_json_output(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = capacity.main(
                [
                    "--scales", "1",
                    "--events-per-workstation-per-minute", "5",
                    "--simulated-minutes", "1",
                    "--json",
                ]
            )
        self.assertEqual(code, 0)
        report = json.loads(buffer.getvalue())
        self.assertEqual(report["label"], "SIMULATED")
        self.assertEqual(report["results"][0]["events"], 5)

    def test_main_table_output(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = capacity.main(
                [
                    "--scales", "1",
                    "--events-per-workstation-per-minute", "5",
                    "--simulated-minutes", "1",
                ]
            )
        self.assertEqual(code, 0)
        self.assertIn("SIMULATED capacity test", buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
