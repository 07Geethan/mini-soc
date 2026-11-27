"""Parse authentication events, detect episodes, and serialize their evidence."""

import csv
import json
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from typing import Iterable, Iterator, TextIO

FIELDS = ("timestamp", "source_ip", "username", "outcome")
TECHNIQUE_ID = "T1110"
TECHNIQUE_URL = "https://attack.mitre.org/techniques/T1110/"


@dataclass(frozen=True)
class Rule:
    threshold: int = 5
    window_minutes: int = 5
    window: timedelta = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if self.threshold < 1 or self.window_minutes < 1:
            raise ValueError("Threshold and window minutes must both be positive.")
        object.__setattr__(self, "window", timedelta(minutes=self.window_minutes))


DEFAULT_RULE = Rule()


def utc_text(timestamp: datetime) -> str:
    return timestamp.isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class AuthEvent:
    timestamp: datetime
    source_ip: str
    username: str
    outcome: str
    line: int

    def record(self) -> dict:
        return {
            "timestamp": utc_text(self.timestamp),
            "source_ip": self.source_ip,
            "username": self.username,
            "outcome": self.outcome,
            "line": self.line,
        }


@dataclass(frozen=True)
class RowWarning:
    line: int
    reason: str

    def __str__(self) -> str:
        return f"Line {self.line}: {self.reason}"


@dataclass(frozen=True)
class Alert:
    failures: tuple[AuthEvent, ...]
    trigger: AuthEvent
    success: AuthEvent | None = None

    @property
    def severity(self) -> str:
        return "high" if self.success is not None else "medium"

    @property
    def evidence(self) -> tuple[AuthEvent, ...]:
        return (*self.failures, self.success) if self.success else self.failures

    @property
    def assessment(self) -> str:
        if self.success:
            return (
                "A subsequent login succeeded from the same source IP and account. "
                "Verify the session's legitimacy before concluding that the account was compromised."
            )
        return "Repeated failures are consistent with suspected brute force."

    @property
    def recommendations(self) -> tuple[str, ...]:
        checks = (
            "Review nearby account activity and check whether the source IP and device are expected.",
            "Review MFA enrollment, challenges, and outcomes for the account.",
        )
        if self.success:
            return (
                "Verify the successful login with the account owner and review activity in that session.",
                *checks,
            )
        return checks

    def record(self, alert_id: str) -> dict:
        return {
            "id": alert_id,
            "title": "Suspected brute force",
            "technique": {"id": TECHNIQUE_ID, "name": "Brute Force", "url": TECHNIQUE_URL},
            "severity": self.severity,
            "source_ip": self.trigger.source_ip,
            "username": self.trigger.username,
            "started_at": utc_text(self.failures[0].timestamp),
            "ended_at": utc_text((self.success or self.failures[-1]).timestamp),
            "triggered_at": utc_text(self.trigger.timestamp),
            "failure_count": len(self.failures),
            "subsequent_success": self.success.record() if self.success else None,
            "assessment": self.assessment,
            "recommendations": list(self.recommendations),
            "evidence": [event.record() for event in self.evidence],
        }


@dataclass(frozen=True)
class Analysis:
    source: str
    rule: Rule
    valid_events: int
    warnings: tuple[RowWarning, ...]
    alerts: tuple[Alert, ...]

    def json_report(self) -> str:
        return json.dumps(
            {
                "source": self.source,
                "rule": {
                    "threshold": self.rule.threshold,
                    "window_minutes": self.rule.window_minutes,
                },
                "valid_events": self.valid_events,
                "skipped_rows": len(self.warnings),
                "warnings": [
                    {"line": warning.line, "reason": warning.reason}
                    for warning in self.warnings
                ],
                "alert_count": len(self.alerts),
                "alerts": [
                    alert.record(alert_id)
                    for alert_id, alert in numbered_alerts(self.alerts)
                ],
            },
            indent=2,
            ensure_ascii=True,
        ) + "\n"


def numbered_alerts(alerts: Iterable[Alert]) -> Iterator[tuple[str, Alert]]:
    for number, alert in enumerate(alerts, start=1):
        yield f"SOC-{number:03d}", alert


def _parse_event(values: dict[str, str], line: int) -> AuthEvent:
    raw_timestamp = values["timestamp"].strip()
    try:
        if len(raw_timestamp) < 16 or raw_timestamp[10] not in "T ":
            raise ValueError
        timestamp = datetime.fromisoformat(raw_timestamp)
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        timestamp = timestamp.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ValueError("Invalid timestamp. Use ISO 8601 with a time of day.") from None

    try:
        raw_ip = values["source_ip"].strip()
        if "%" in raw_ip:
            raise ValueError
        source_ip = str(ip_address(raw_ip))
    except ValueError:
        raise ValueError("Invalid source IP. Use an IPv4 or IPv6 address.") from None

    username = values["username"].strip()
    if not username or not username.isprintable():
        raise ValueError("Username must contain printable characters.")
    outcome = values["outcome"].strip().lower()
    if outcome not in ("success", "failure"):
        raise ValueError("Outcome must be success or failure.")
    return AuthEvent(timestamp, source_ip, username, outcome, line)


def _read_fields(line: str) -> list[str]:
    try:
        line.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("Invalid UTF-8.") from None
    return next(csv.reader([line], strict=True), [])


def parse_events(stream: TextIO) -> tuple[list[AuthEvent], list[RowWarning]]:
    """Read one event per physical line so an invalid quote cannot hide later rows."""
    try:
        header = [name.strip() for name in _read_fields(stream.readline())]
    except (csv.Error, ValueError) as error:
        raise ValueError(f"Invalid CSV header: {error}") from None
    missing = [name for name in FIELDS if name not in header]
    if missing:
        raise ValueError(f"Missing CSV columns: {', '.join(missing)}.")
    if len(header) != len(set(header)) or "" in header:
        raise ValueError("CSV column names must be unique and nonempty.")

    events, warnings = [], []
    for line_number, line in enumerate(stream, start=2):
        if not line.strip():
            continue
        try:
            row = _read_fields(line)
            if len(row) != len(header):
                raise ValueError(f"Expected {len(header)} fields, found {len(row)}.")
            events.append(_parse_event(dict(zip(header, row)), line_number))
        except (csv.Error, ValueError) as error:
            warnings.append(RowWarning(line_number, str(error)))
    return events, warnings


def _detect_pair(events: list[AuthEvent], rule: Rule) -> Iterator[Alert]:
    recent: deque[AuthEvent] = deque()
    failures: list[AuthEvent] = []

    for event in sorted(events, key=lambda item: (item.timestamp, item.line)):
        if failures:
            if event.timestamp - failures[-1].timestamp > rule.window:
                yield Alert(tuple(failures), failures[rule.threshold - 1])
                failures = []
            elif event.outcome == "success":
                yield Alert(tuple(failures), failures[rule.threshold - 1], event)
                failures = []
                continue
            else:
                failures.append(event)
                continue

        if event.outcome == "success":
            continue
        while recent and event.timestamp - recent[0].timestamp > rule.window:
            recent.popleft()
        recent.append(event)
        if len(recent) >= rule.threshold:
            failures = list(recent)
            recent.clear()

    if failures:
        yield Alert(tuple(failures), failures[rule.threshold - 1])


def detect_alerts(events: Iterable[AuthEvent], rule: Rule) -> tuple[Alert, ...]:
    groups = defaultdict(list)
    for event in events:
        groups[event.source_ip, event.username].append(event)
    alerts = [alert for group in groups.values() for alert in _detect_pair(group, rule)]
    return tuple(sorted(alerts, key=lambda alert: (alert.trigger.timestamp, alert.trigger.line)))


def analyze(stream: TextIO, source: str, rule: Rule) -> Analysis:
    events, warnings = parse_events(stream)
    return Analysis(source, rule, len(events), tuple(warnings), detect_alerts(events, rule))
