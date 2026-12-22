"""Summarize severity levels in a local text log."""

import argparse
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterable


# Keep the report readable even when an error repeats thousands of times.
MAX_EXAMPLES = 5
DEFAULT_FAILED_LOGIN_WINDOW_SECONDS = 60

# Match the sample format: timestamp, severity, service, and message.
LOG_LINE = re.compile(
    r"""
    ^(?P<timestamp>
        \d{4}-\d{2}-\d{2}           # Date
        [ T]\d{2}:\d{2}:\d{2}        # Time
        (?:\.\d+)?Z?                # Optional fractions and UTC marker
    )\s+
    (?P<level>INFO|WARNING|WARN|ERROR)\s+
    (?P<service>\S+)\s+              # Service name
    (?P<message>.+?)\s*$
    """,
    re.IGNORECASE | re.VERBOSE,
)

FAILED_LOGIN_MESSAGE = re.compile(
    r"(?:Invalid credentials|Authentication failed)(?: for \S+)?",
    re.IGNORECASE,
)


@dataclass
class EventGroup:
    count: int = 0
    example_lines: list[int] = field(default_factory=list)

    def record(self, line_number: int) -> None:
        self.count += 1
        if len(self.example_lines) < MAX_EXAMPLES:
            self.example_lines.append(line_number)


@dataclass
class FailedLoginWindow:
    count: int
    first: datetime
    last: datetime
    example_lines: list[int]


@dataclass
class Summary:
    """Counts and source locations collected from a log file."""

    total: int = 0
    counts: Counter[str] = field(default_factory=Counter)
    errors: dict[str, EventGroup] = field(default_factory=lambda: defaultdict(EventGroup))
    failed_logins: dict[str, FailedLoginWindow] = field(default_factory=dict)
    failed_login_window_seconds: int = DEFAULT_FAILED_LOGIN_WINDOW_SECONDS
    unrecognized_count: int = 0
    unrecognized_examples: list[tuple[int, str]] = field(default_factory=list)


def parse_timestamp(value: str) -> datetime:
    """Use UTC for timestamps with a Z suffix and for unmarked timestamps."""
    whole_seconds, dot, fraction = value.rstrip("Zz").partition(".")
    if dot:
        # Normalize to datetime's microsecond precision.
        value = f"{whole_seconds}.{fraction[:6]:0<6}"
    else:
        value = whole_seconds
    return datetime.fromisoformat(value)


def busiest_window(
    events: list[tuple[datetime, int]], window_seconds: int
) -> FailedLoginWindow:
    """Find the earliest of the largest inclusive windows in a nonempty event list."""
    events.sort()
    start = best_start = best_end = 0
    for end, (timestamp, _) in enumerate(events):
        while (timestamp - events[start][0]).total_seconds() > window_seconds:
            start += 1
        if end - start > best_end - best_start:
            best_start, best_end = start, end

    examples_end = min(best_end + 1, best_start + MAX_EXAMPLES)
    return FailedLoginWindow(
        count=best_end - best_start + 1,
        first=events[best_start][0],
        last=events[best_end][0],
        example_lines=[line_number for _, line_number in events[best_start:examples_end]],
    )


def analyze_lines(
    lines: Iterable[str],
    *,
    failed_login_window_seconds: int = DEFAULT_FAILED_LOGIN_WINDOW_SECONDS,
) -> Summary:
    """Count recognized events and retain unrecognized lines for review."""
    if failed_login_window_seconds < 1:
        raise ValueError("failed-login window must be at least one second")
    summary = Summary(failed_login_window_seconds=failed_login_window_seconds)
    login_events: dict[str, list[tuple[datetime, int]]] = defaultdict(list)
    for line_number, line in enumerate(lines, start=1):
        summary.total += 1
        original_line = line.rstrip("\r\n")
        match = LOG_LINE.match(original_line)
        timestamp = None
        if match:
            try:
                timestamp = parse_timestamp(match.group("timestamp"))
            except ValueError:
                pass
        if not match or timestamp is None:
            summary.unrecognized_count += 1
            if len(summary.unrecognized_examples) < MAX_EXAMPLES:
                summary.unrecognized_examples.append((line_number, original_line))
            continue

        level = match.group("level").upper()
        if level == "WARNING":
            level = "WARN"
        summary.counts[level] += 1

        message = match.group("message")
        if level == "ERROR":
            summary.errors[message].record(line_number)
        if FAILED_LOGIN_MESSAGE.fullmatch(message):
            login_events[match.group("service")].append((timestamp, line_number))
    for service, events in login_events.items():
        summary.failed_logins[service] = busiest_window(events, failed_login_window_seconds)
    return summary


def print_summary(summary: Summary, failed_login_threshold: int = 5) -> None:
    """Display counts, grouped errors, and lines the parser could not read."""
    print(f"Lines analyzed: {summary.total}")
    for level in ("INFO", "WARN", "ERROR"):
        print(f"{level}: {summary.counts[level]}")
    print(f"Unrecognized: {summary.unrecognized_count}")
    print("\nError messages:")
    if not summary.errors:
        print("  None")
    sorted_errors = sorted(
        summary.errors.items(),
        key=lambda item: (-item[1].count, item[0]),
    )
    for message, error in sorted_errors:
        references = ", ".join(str(number) for number in error.example_lines)
        print(f"  {error.count}  {message} (example lines: {references})")

    print(
        f"\nFailed-login findings (threshold: {failed_login_threshold}, "
        f"window: {summary.failed_login_window_seconds}s):"
    )
    findings = [
        (service, events)
        for service, events in summary.failed_logins.items()
        if events.count >= failed_login_threshold
    ]
    if not findings:
        print("  None")
    for service, events in sorted(findings, key=lambda item: (-item[1].count, item[0])):
        references = ", ".join(str(number) for number in events.example_lines)
        period = f"{events.first.isoformat(sep=' ')} to {events.last.isoformat(sep=' ')} UTC"
        print(f"  {service}: {events.count} matching lines (example lines: {references})")
        print(f"    {period}")

    if summary.unrecognized_count:
        print("\nUnrecognized line examples:")
        for line_number, original_line in summary.unrecognized_examples:
            print(f"  {line_number}: {original_line}")
        if summary.unrecognized_count > len(summary.unrecognized_examples):
            print("  Additional unrecognized lines are available in the source file.")


def positive_integer(value: str) -> int:
    try:
        number = int(value)
        if number > 0:
            return number
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("must be a positive integer")


def main() -> int:
    parser = argparse.ArgumentParser(description="Summarize a local log file.")
    parser.add_argument("file", type=Path, help="Path to a UTF-8 text log")
    parser.add_argument(
        "--failed-login-threshold",
        type=positive_integer,
        default=5,
        help="minimum failures in a service's window to report (default: %(default)s)",
    )
    parser.add_argument(
        "--failed-login-window-seconds",
        type=positive_integer,
        default=DEFAULT_FAILED_LOGIN_WINDOW_SECONDS,
        help="maximum seconds between the first and last failure (default: %(default)s)",
    )
    args = parser.parse_args()

    try:
        with args.file.open(encoding="utf-8-sig") as log_file:
            summary = analyze_lines(
                log_file, failed_login_window_seconds=args.failed_login_window_seconds
            )
    except (OSError, UnicodeError) as error:
        parser.exit(1, f"Could not read {args.file}: {error}\n")

    print_summary(summary, args.failed_login_threshold)
    return 0


if __name__ == "__main__":
    # Keep the report printable when stdout uses a legacy encoding.
    sys.stdout.reconfigure(errors="backslashreplace")
    raise SystemExit(main())
