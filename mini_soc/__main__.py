"""Command-line entry point for Mini SOC."""

import argparse
import sys
from pathlib import Path

from .analysis import DEFAULT_RULE, Analysis, Rule, TECHNIQUE_ID, analyze, numbered_alerts, utc_text

SAMPLE = Path(__file__).resolve().parent.parent / "sample_logs.csv"


def print_summary(report: Analysis) -> None:
    print(f"Analyzed {report.source!r}")
    print(
        f"Rule: {report.rule.threshold} failures in {report.rule.window_minutes} min "
        "for the same source IP and account"
    )
    print(
        f"Valid events: {report.valid_events} | Skipped rows: {len(report.warnings)} "
        f"| Alerts: {len(report.alerts)}"
    )
    if not report.alerts:
        print("No alerts matched the rule.")

    for alert_id, alert in numbered_alerts(report.alerts):
        evidence = alert.evidence
        start, end = evidence[0], evidence[-1]
        print(f"\n{alert_id} [{alert.severity.upper()}] Suspected brute force ({TECHNIQUE_ID})")
        print(f"  Account: {start.username} | Source IP: {start.source_ip}")
        print(f"  Episode: {utc_text(start.timestamp)} to {utc_text(end.timestamp)}")
        print(f"  Triggered: {utc_text(alert.trigger.timestamp)}")
        print(f"  Failures in episode: {len(alert.failures)}")
        print(f"  Assessment: {alert.assessment}")
        print("  Evidence:")
        for event in evidence:
            print(f"    {utc_text(event.timestamp)}  {event.outcome:<7}  CSV line {event.line}")
        print("  Investigation:")
        for recommendation in alert.recommendations:
            print(f"    - {recommendation}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Triage authentication logs from a CSV.")
    parser.add_argument("input", type=Path, nargs="?", default=SAMPLE, help="CSV path (default: sample_logs.csv)")
    parser.add_argument(
        "--threshold", type=int, default=DEFAULT_RULE.threshold,
        help="minimum failures (default: %(default)s)",
    )
    parser.add_argument(
        "--window-minutes", type=int, default=DEFAULT_RULE.window_minutes,
        help="sliding window in minutes (default: %(default)s)",
    )
    parser.add_argument("-o", "--output", type=Path, help="write the structured report to this JSON path")
    args = parser.parse_args(argv)

    try:
        rule = Rule(args.threshold, args.window_minutes)
        with args.input.open(encoding="utf-8-sig", errors="surrogateescape", newline="") as stream:
            report = analyze(stream, str(args.input), rule)
        for warning in report.warnings:
            print(f"Warning: {warning}", file=sys.stderr)

        if args.output is not None:
            if args.output.exists() and args.input.samefile(args.output):
                raise ValueError("The JSON output path must differ from the input CSV.")
            args.output.write_text(report.json_report(), encoding="utf-8")
    except (OSError, ValueError, OverflowError) as error:
        parser.exit(2, f"Error: {error}\n")

    print_summary(report)
    if args.output is not None:
        print(f"\nJSON report written to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
