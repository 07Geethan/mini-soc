import json
import subprocess
import sys
import unittest
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

from mini_soc.analysis import AuthEvent, Rule, analyze, detect_alerts, parse_events

ROOT = Path(__file__).resolve().parents[1]
HEADER = "timestamp,source_ip,username,outcome\n"
START = datetime(2026, 11, 27, 9, tzinfo=timezone.utc)
IP = "198.51.100.24"
USER = "billing-admin"


def failures(*offsets: int) -> list[AuthEvent]:
    return [
        AuthEvent(START + timedelta(seconds=offset), IP, USER, "failure", line)
        for line, offset in enumerate(offsets, start=2)
    ]


class DetectionTests(unittest.TestCase):
    def test_normal_login_and_typo_retry(self):
        events = failures(0, 30) + [AuthEvent(START + timedelta(minutes=1), IP, USER, "success", 4)]
        self.assertEqual(detect_alerts(events, Rule()), ())
        self.assertEqual(detect_alerts(events[-1:], Rule()), ())

    def test_threshold_and_inclusive_window_boundary(self):
        events = failures(0, 60, 120, 180, 300)
        self.assertEqual(detect_alerts(events[:4], Rule()), ())
        alert, = detect_alerts(events, Rule())
        self.assertEqual(alert.failures, tuple(events))
        self.assertEqual(alert.trigger, events[-1])
        self.assertEqual(alert.severity, "medium")

    def test_expired_failure_is_not_counted_but_window_can_slide(self):
        events = failures(0, 60, 120, 180, 301, 330)
        self.assertEqual(detect_alerts(events[:5], Rule()), ())
        alert, = detect_alerts(reversed(events), Rule())
        self.assertEqual(alert.failures, tuple(events[1:]))

    def test_groups_by_ip_and_username(self):
        events = failures(0, 30, 60, 90)
        events += [
            AuthEvent(START, "192.0.2.10", USER, "failure", 6),
            AuthEvent(START, IP, "other-account", "failure", 7),
        ]
        self.assertEqual(detect_alerts(events, Rule()), ())

    def test_long_burst_is_one_episode_and_idle_gap_rearms(self):
        events = failures(0, 60, 120, 180, 240, 300, 540, 841, 901, 961, 1021, 1081)
        first, second = detect_alerts(events, Rule())
        self.assertEqual(first.failures, tuple(events[:7]))
        self.assertEqual(second.failures, tuple(events[7:]))
        self.assertEqual(second.trigger, events[-1])

    def test_followup_success_closes_episode_and_raises_severity(self):
        events = failures(0, 30, 60, 90, 120, 190, 200, 210, 220, 230)
        success = AuthEvent(START + timedelta(seconds=180), IP, USER, "success", 12)
        wrong_pair = AuthEvent(START + timedelta(seconds=121), IP, "other-account", "success", 13)
        first, second = detect_alerts([*events, success, wrong_pair], Rule())
        self.assertEqual(first.success, success)
        self.assertEqual(first.evidence, (*events[:5], success))
        self.assertEqual(first.severity, "high")
        self.assertEqual(second.failures, tuple(events[5:]))
        self.assertEqual(second.severity, "medium")

    def test_late_success_does_not_escalate(self):
        events = failures(0, 30, 60, 90, 120)
        success = AuthEvent(START + timedelta(seconds=421), IP, USER, "success", 7)
        alert, = detect_alerts([*events, success], Rule())
        self.assertIsNone(alert.success)

    def test_success_before_threshold_and_equal_timestamp_order(self):
        events = failures(0, 30, 60, 90)
        time = START + timedelta(seconds=120)
        early = AuthEvent(time, IP, USER, "success", 6)
        fifth = AuthEvent(time, IP, USER, "failure", 7)
        later = AuthEvent(time, IP, USER, "success", 8)
        alert, = detect_alerts([later, *events, early, fifth], Rule())
        self.assertEqual(alert.success, later)

    def test_rule_overrides_and_positive_validation(self):
        events = failures(0, 61)
        self.assertEqual(detect_alerts(events, Rule(2, 1)), ())
        self.assertEqual(len(detect_alerts(events, Rule(2, 2))), 1)
        self.assertEqual(len(detect_alerts(events[:1], Rule(1, 1))), 1)
        with self.assertRaises(ValueError):
            Rule(0, 5)
        with self.assertRaises(ValueError):
            Rule(5, 0)


class ParsingTests(unittest.TestCase):
    def test_malformed_rows_warn_and_later_rows_survive(self):
        stream = StringIO(
            HEADER
            + "2026-11-27,192.0.2.10,alex,failure\n"
            + "2026-11-27T09:00:00Z,invalid,alex,failure\n"
            + "2026-11-27T09:00:00Z,192.0.2.10,,failure\n"
            + "2026-11-27T09:00:00Z,192.0.2.10,alex,unknown\n"
            + "2026-11-27T09:00:00Z,192.0.2.10,alex\n"
            + '2026-11-27T09:00:00Z,192.0.2.10,"alex,failure\n'
            + "2026-11-27T09:00:00Z,192.0.2.10,al\udcffex,failure\n"
            + "\n"
            + '2026-11-27T14:30:00+05:30,2001:0DB8::1,"alex, sr.",SUCCESS\n'
        )
        events, warnings = parse_events(stream)
        self.assertEqual([warning.line for warning in warnings], list(range(2, 9)))
        self.assertTrue(all(warning.reason for warning in warnings))
        self.assertEqual(events, [AuthEvent(START, "2001:db8::1", "alex, sr.", "success", 10)])

    def test_missing_header_is_a_file_error(self):
        with self.assertRaisesRegex(ValueError, "Missing CSV columns: outcome"):
            parse_events(StringIO("timestamp,source_ip,username\n"))

    def test_reordered_columns_and_naive_utc(self):
        events, warnings = parse_events(StringIO(
            "outcome,username,timestamp,source_ip,region\n"
            "failure,Alex,2026-11-27 09:00:00,192.0.2.10,local\n"
        ))
        self.assertEqual(warnings, [])
        self.assertEqual(events, [AuthEvent(START, "192.0.2.10", "Alex", "failure", 2)])


class ReportTests(unittest.TestCase):
    def test_sample_report_has_traceable_evidence(self):
        path = ROOT / "sample_logs.csv"
        with path.open(encoding="utf-8") as stream:
            report = json.loads(analyze(stream, path.name, Rule()).json_report())
        self.assertEqual((report["valid_events"], report["skipped_rows"], report["alert_count"]), (16, 0, 2))
        first, second = report["alerts"]
        self.assertEqual((first["id"], first["severity"], first["failure_count"]), ("SOC-001", "medium", 6))
        self.assertEqual((second["id"], second["severity"], second["failure_count"]), ("SOC-002", "high", 5))
        self.assertEqual(second["technique"]["id"], "T1110")
        self.assertEqual(second["subsequent_success"], second["evidence"][-1])
        self.assertEqual(second["subsequent_success"]["line"], 17)
        self.assertTrue(any("MFA" in item for item in second["recommendations"]))
        self.assertEqual(report, json.loads((ROOT / "examples" / "sample_report.json").read_text()))

    def test_cli_warns_and_exports_a_no_alert_report(self):
        with TemporaryDirectory() as directory:
            input_path = Path(directory) / "logs.csv"
            output_path = Path(directory) / "report.json"
            input_path.write_bytes(
                b"\xef\xbb\xbf" + HEADER.encode()
                + b"invalid,row\r\n"
                + b"2026-11-27T09:00:00Z,192.0.2.10,alex,success\r\n"
            )
            run = subprocess.run(
                [sys.executable, "-m", "mini_soc", str(input_path), "-o", str(output_path)],
                cwd=ROOT, capture_output=True, text=True, check=True,
            )
            self.assertIn("Warning: Line 2:", run.stderr)
            self.assertIn("No alerts matched the rule.", run.stdout)
            report = json.loads(output_path.read_text())
            self.assertEqual(report["valid_events"], 1)
            self.assertEqual(report["skipped_rows"], 1)
            self.assertEqual(report["alerts"], [])

    def test_cli_refuses_to_overwrite_the_input(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "logs.csv"
            path.write_text(HEADER)
            run = subprocess.run(
                [sys.executable, "-m", "mini_soc", str(path), "-o", str(path)],
                cwd=ROOT, capture_output=True, text=True,
            )
            self.assertEqual(run.returncode, 2)
            self.assertIn("output path must differ", run.stderr)
            self.assertEqual(path.read_text(), HEADER)


if __name__ == "__main__":
    unittest.main()
