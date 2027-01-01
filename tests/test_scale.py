"""Small-scale run of benchmarks/scale_test.py (SIMULATED workload).

Asserts the benchmark completes end to end at 2,000 events and that
the incremental correlation batch examines far fewer records than
the full correlation -- the no-full-scan property -- without
asserting on wall-clock timings, which would be flaky.
"""

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

import helpers


def _load_scale_test():
    path = helpers.ROOT / "benchmarks" / "scale_test.py"
    spec = importlib.util.spec_from_file_location("scale_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ScaleTestTests(unittest.TestCase):
    def test_two_thousand_events_end_to_end(self):
        scale_test = _load_scale_test()
        with tempfile.TemporaryDirectory() as tmp:
            result = scale_test.run_scale(
                2000,
                incremental_events=200,
                query_repeats=10,
                tmp_dir=tmp,
            )
        self.assertEqual(result["label"], "SIMULATED")
        self.assertEqual(result["imported"], 2000)
        self.assertEqual(result["rejected"], 0)
        self.assertEqual(result["duplicates"], 0)
        self.assertEqual(result["full_correlation_records"], 2000)
        self.assertGreater(result["full_correlation_alerts"], 0)
        self.assertGreater(result["insert_events_per_second"], 0)
        self.assertGreater(result["db_size_mb"], 0)
        self.assertGreater(result["peak_rss_mb"], 0)
        self.assertGreaterEqual(
            result["query_p95_ms"], result["query_p50_ms"]
        )
        # Incremental batch: 200 new records plus bounded lookback,
        # strictly less than examining the whole store again.
        self.assertEqual(
            result["incremental_correlation_new_records"], 200
        )
        self.assertLess(
            result["incremental_correlation_records_examined"],
            result["full_correlation_records"],
        )
        self.assertLess(
            result["incremental_detection_events_examined"],
            result["total_stored"],
        )
        # JSON output shape is serialisable and the table renders.
        json.dumps(result)
        table = scale_test.format_table(result)
        self.assertIn("SIMULATED", table)
        self.assertIn("incremental correlation", table)


if __name__ == "__main__":
    unittest.main()
