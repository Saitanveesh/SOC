"""Correlation rules plus Zeek/Linux ingest tests (synthetic data)."""

import json
import tempfile
import unittest
from pathlib import Path

import helpers
from soc.correlation import correlate, run_correlation
from soc.ingest import (
    FORMATS,
    IngestContext,
    load_role_map,
    parse_linux,
    parse_log_file,
    parse_log_text,
    parse_zeek,
)
from soc.monitoring import validate_record
from soc.storage import EventStore

ROLE_MAP = {
    "192.0.2.10": "attacker",
    "192.0.2.20": "victim",
    "198.51.100.30": "monitor",
    "198.51.100.40": "blue_team",
    "fictional-linux-victim": "victim",
    "fictional-windows-victim": "victim",
}
SAMPLES = helpers.ROOT / "monitoring" / "samples"


def ctx(**overrides):
    values = {
        "instance_id": "PTI-01",
        "exercise_id": "EX-1",
        "role_map": dict(ROLE_MAP),
        "synthetic": True,
    }
    values.update(overrides)
    return IngestContext(**values)


def auth_failure(event_id, minute, second=0, user="fictional.employee",
                 exercise="EX-1"):
    return {
        "kind": "endpoint_event",
        "event_id": event_id,
        "exercise_id": exercise,
        "instance_id": "PTI-01",
        "timestamp": f"2026-01-01T10:{minute:02d}:{second:02d}+00:00",
        "role": "victim",
        "event_type": "authentication_failure",
        "summary": "Synthetic failed login",
        "severity": "low",
        "user": user,
        "synthetic": True,
        "source": "synthetic",
    }


def network_event(event_id, minute, severity="high", exercise="EX-1"):
    return {
        "kind": "network_event",
        "event_id": event_id,
        "exercise_id": exercise,
        "instance_id": "PTI-01",
        "timestamp": f"2026-01-01T10:{minute:02d}:00+00:00",
        "source_role": "attacker",
        "destination_role": "victim",
        "protocol": "tcp",
        "summary": "Synthetic exercise traffic",
        "severity": severity,
        "synthetic": True,
        "source": "synthetic",
    }


class CorrelationRuleTests(unittest.TestCase):
    def test_auth_failure_rule(self):
        records = [auth_failure("E1", 1), auth_failure("E2", 2),
                   auth_failure("E3", 3)]
        alerts = correlate(records)
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(validate_record(alert), [])
        self.assertEqual(alert["evidence_event_ids"], ["E1", "E2", "E3"])
        self.assertEqual(alert["severity"], "high")
        self.assertTrue(alert["synthetic"])
        # Deterministic: same input, same alert identity.
        self.assertEqual(correlate(records)[0]["alert_id"],
                         alert["alert_id"])
        self.assertEqual(correlate(records)[0]["fingerprint"],
                         alert["fingerprint"])

    def test_auth_failure_window_user_and_exercise_separation(self):
        # Spread over more than ten minutes: no alert.
        spread = [auth_failure("E1", 1), auth_failure("E2", 7),
                  auth_failure("E3", 13)]
        self.assertEqual(correlate(spread), [])
        # Different users do not combine.
        mixed = [auth_failure("E1", 1, user="a.example"),
                 auth_failure("E2", 2, user="b.example"),
                 auth_failure("E3", 3, user="a.example")]
        self.assertEqual(correlate(mixed), [])
        # Different exercises do not combine.
        split = [auth_failure("E1", 1), auth_failure("E2", 2),
                 auth_failure("E3", 3, exercise="EX-2")]
        self.assertEqual(correlate(split), [])
        # Two failures are not enough.
        self.assertEqual(
            correlate([auth_failure("E1", 1), auth_failure("E2", 2)]), []
        )

    def test_network_endpoint_rule(self):
        records = [network_event("N1", 5), auth_failure("E1", 7)]
        alerts = correlate(records)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["evidence_event_ids"], ["N1", "E1"])
        self.assertEqual(validate_record(alerts[0]), [])
        # Endpoint event too far away: no correlation.
        far = [network_event("N1", 5), auth_failure("E1", 20)]
        self.assertEqual(correlate(far), [])
        # Low-severity network traffic is not a network alert.
        quiet = [network_event("N1", 5, severity="info"),
                 auth_failure("E1", 6)]
        self.assertEqual(correlate(quiet), [])

    def test_escalation_rule(self):
        records = [
            network_event(f"N{i}", i, severity="critical")
            for i in range(1, 6)
        ]
        alerts = correlate(records)
        escalation = [
            a for a in alerts if a["source_event_id"] == "correlation-escalation"
        ]
        self.assertEqual(len(escalation), 1)
        self.assertEqual(escalation[0]["severity"], "critical")
        self.assertEqual(len(escalation[0]["evidence_event_ids"]), 5)
        self.assertEqual(correlate(records[:4]), [])

    def test_run_correlation_dedupes_on_rerun(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EventStore(Path(tmp) / "events.db")
            try:
                store.insert_many([
                    auth_failure("E1", 1), auth_failure("E2", 2),
                    auth_failure("E3", 3),
                ])
                first = run_correlation(store, "PTI-01", "EX-1")
                self.assertEqual(first["alerts_created"], 1)
                self.assertEqual(first["duplicates"], 0)
                second = run_correlation(store, "PTI-01", "EX-1")
                self.assertEqual(second["alerts_created"], 0)
                self.assertEqual(second["duplicates"], 1)
                stored = store.query(kind="security_alert")
                self.assertEqual(len(stored), 1)
            finally:
                store.close()


class ZeekIngestTests(unittest.TestCase):
    def test_sample_file(self):
        result = parse_log_file(
            SAMPLES / "zeek.synthetic.jsonl", "zeek", ctx()
        )
        self.assertEqual(result.rejected, [])
        self.assertEqual(len(result.records), 3)
        for record in result.records:
            self.assertEqual(validate_record(record), [])
            self.assertEqual(record["source"], "zeek")
            self.assertEqual(record["kind"], "network_event")
            self.assertTrue(record["synthetic"])
        conn, dns, http = result.records
        self.assertEqual(
            (conn["source_role"], conn["destination_role"]),
            ("attacker", "victim"),
        )
        self.assertEqual(conn["destination_port"], 443)
        self.assertIn("DNS query", dns["summary"])
        self.assertIn("HTTP GET", http["summary"])

    def test_tsv_with_fields_header(self):
        text = (
            "#separator \\x09\n"
            "#path\tconn\n"
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\t"
            "id.resp_p\tproto\tservice\tconn_state\n"
            "1767225660.0\tCSYNTHETIC1\t192.0.2.10\t51234\t192.0.2.20\t"
            "443\ttcp\tssl\tSF\n"
        )
        result = parse_zeek(text, ctx())
        self.assertEqual(result.rejected, [])
        self.assertEqual(len(result.records), 1)
        self.assertEqual(result.records[0]["destination_port"], 443)
        self.assertEqual(result.records[0]["source_event_id"], "CSYNTHETIC1")

    def test_malformed_and_unmapped_rejected(self):
        good = {
            "ts": 1767225660.0, "uid": "C1", "_path": "conn",
            "id.orig_h": "192.0.2.10", "id.resp_h": "192.0.2.20",
            "id.resp_p": 443, "proto": "tcp",
        }
        unmapped = dict(good, uid="C2", **{"id.resp_h": "203.0.113.99"})
        text = "\n".join([
            json.dumps(good),
            "{not json",
            json.dumps(unmapped),
            json.dumps({"uid": "C3"}),
        ])
        result = parse_zeek(text, ctx())
        self.assertEqual(len(result.records), 1)
        self.assertEqual(len(result.rejected), 3)
        reasons = " ".join(entry.reason for entry in result.rejected)
        self.assertIn("role map", reasons)

    def test_notice_raises_alert(self):
        entry = {
            "ts": 1767225660.0, "uid": "N1", "_path": "notice",
            "id.orig_h": "192.0.2.10", "id.resp_h": "192.0.2.20",
            "note": "Synthetic::Notice", "msg": "fictional notice",
        }
        result = parse_zeek(json.dumps(entry), ctx())
        self.assertEqual(
            [r["kind"] for r in result.records],
            ["network_event", "security_alert"],
        )


class LinuxIngestTests(unittest.TestCase):
    def test_sample_file(self):
        role_map = load_role_map(SAMPLES / "role-map.example.json")
        result = parse_log_file(
            SAMPLES / "linux-auth.synthetic.log", "linux",
            ctx(role_map=role_map),
        )
        self.assertEqual(result.rejected, [])
        self.assertEqual(len(result.records), 6)
        for record in result.records:
            self.assertEqual(validate_record(record), [])
            self.assertEqual(record["source"], "linux")
            self.assertEqual(record["role"], "victim")
        types = [r["event_type"] for r in result.records]
        self.assertEqual(types.count("authentication_failure"), 4)
        self.assertIn("authentication_success", types)
        self.assertIn("sudo_command", types)
        sudo = next(r for r in result.records
                    if r["event_type"] == "sudo_command")
        self.assertEqual(sudo["severity"], "medium")
        self.assertEqual(sudo["user"], "fictional.employee")

    def test_syslog_timestamp_and_invalid_user(self):
        text = (
            "Jan  1 10:01:00 fictional-linux-victim sshd[99]: "
            "Failed password for invalid user fictional.guest "
            "from 192.0.2.10 port 51234 ssh2\n"
        )
        result = parse_linux(text, ctx())
        self.assertEqual(result.rejected, [])
        record = result.records[0]
        self.assertEqual(record["event_type"], "authentication_failure")
        self.assertEqual(record["user"], "fictional.guest")
        self.assertIn("T10:01:00", record["timestamp"])

    def test_malformed_and_unmapped_rejected(self):
        text = "\n".join([
            "2026-01-01T10:01:00+00:00 unknown-host sshd[1]: "
            "Failed password for fictional.employee "
            "from 192.0.2.10 port 51234 ssh2",
            "this is not a log line at all",
            "2026-01-01T10:02:00+00:00 fictional-linux-victim "
            "cron[2]: some unrelated job ran",
            "type=USER_AUTH msg=audit(1767225660.0:1): "
            "acct=\"fictional.employee\" res=failed",
        ])
        result = parse_linux(text, ctx())
        self.assertEqual(result.records, [])
        self.assertEqual(len(result.rejected), 4)
        reasons = " ".join(entry.reason for entry in result.rejected)
        self.assertIn("role map", reasons)
        self.assertIn("hostname", reasons)

    def test_formats_wired_into_parse_log_text(self):
        self.assertIn("zeek", FORMATS)
        self.assertIn("linux", FORMATS)
        zeek = parse_log_text(
            (SAMPLES / "zeek.synthetic.jsonl").read_text(), "zeek", ctx()
        )
        self.assertEqual(len(zeek.records), 3)
        linux = parse_log_text(
            (SAMPLES / "linux-auth.synthetic.log").read_text(),
            "linux", ctx(),
        )
        self.assertEqual(len(linux.records), 6)
        with self.assertRaises(ValueError):
            parse_log_text("x", "nope", ctx())


if __name__ == "__main__":
    unittest.main()
