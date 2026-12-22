import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from analyze import analyze_lines, print_summary


class LogAnalysisTests(unittest.TestCase):
    def test_counts_levels_and_groups_errors_with_line_numbers(self):
        lines = [
            "2026-01-10 14:35:00 INFO auth Login attempt\n",
            "2026-01-10 14:35:01 WARNING auth Invalid credentials\n",
            "2026-01-10 14:35:02 ERROR auth Database failed\n",
            "2026-01-10 14:35:03 ERROR api Database failed\n",
        ]
        summary = analyze_lines(lines)
        self.assertEqual(summary.total, 4)
        self.assertEqual(dict(summary.counts), {"INFO": 1, "WARN": 1, "ERROR": 2})
        error = summary.errors["Database failed"]
        self.assertEqual(error.count, 2)
        self.assertEqual(error.example_lines, [3, 4])

    def test_unrecognized_lines_are_preserved_in_output(self):
        summary = analyze_lines(["not a recognized log\n", "\n"])
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            print_summary(summary)
        self.assertEqual(summary.unrecognized_count, 2)
        self.assertEqual(summary.unrecognized_examples, [(1, "not a recognized log"), (2, "")])
        self.assertIn("1: not a recognized log", output.getvalue())
        self.assertIn("Unrecognized: 2", output.getvalue())

    def test_message_containing_error_is_not_a_severity(self):
        summary = analyze_lines(["2026-01-10 14:35:00 INFO api Previous ERROR cleared\n"])
        self.assertEqual(summary.counts["INFO"], 1)
        self.assertEqual(summary.counts["ERROR"], 0)

    def test_empty_input(self):
        summary = analyze_lines([])
        self.assertEqual(summary.total, 0)
        self.assertFalse(summary.errors)

    def test_repeated_lines_have_exact_counts_and_limited_examples(self):
        error = "2026-01-10 14:35:00 ERROR api Database failed\n"
        summary = analyze_lines([error] * 10 + ["unknown\n"] * 10)

        self.assertEqual(summary.errors["Database failed"].count, 10)
        self.assertEqual(summary.errors["Database failed"].example_lines, [1, 2, 3, 4, 5])
        self.assertEqual(summary.unrecognized_count, 10)
        self.assertEqual(len(summary.unrecognized_examples), 5)

    def test_failed_login_findings_group_by_service_and_threshold(self):
        lines = [
            "2026-01-10 14:35:00 WARN auth Invalid credentials for user_1\n",
            "2026-01-10 14:35:01 ERROR auth INVALID CREDENTIALS for user_2\n",
            "2026-01-10 14:35:02 INFO api invalid credentials\n",
            "2026-01-10 14:35:03 WARN api Invalid credentials\n",
            "2026-01-10 14:35:04 WARN api Invalid credentials\n",
            "2026-01-10 14:35:05 WARN web Invalid credentials\n",
        ]
        summary = analyze_lines(lines)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            print_summary(summary, failed_login_threshold=2)

        self.assertEqual(summary.failed_logins["auth"].example_lines, [1, 2])
        self.assertIn("auth: 2 matching lines (example lines: 1, 2)", output.getvalue())
        self.assertIn("api: 3 matching lines", output.getvalue())
        self.assertNotIn("web: 1 matching lines", output.getvalue())

    def test_failed_login_examples_are_bounded(self):
        line = "2026-01-10 14:35:00 WARN auth Invalid credentials\n"
        group = analyze_lines([line] * 8).failed_logins["auth"]
        self.assertEqual(group.count, 8)
        self.assertEqual(group.example_lines, [1, 2, 3, 4, 5])

    def test_failed_login_window_sorts_events_and_includes_boundary(self):
        lines = [
            "2026-01-10T14:36:00Z WARN auth Invalid credentials\n",
            "2026-01-10 14:35:00 WARN auth Authentication failed\n",
            "2026-01-10 14:36:00.000001 WARN auth Invalid credentials\n",
        ]

        group = analyze_lines(lines).failed_logins["auth"]
        self.assertEqual(group.count, 2)
        self.assertEqual(group.example_lines, [2, 1])

    def test_invalid_timestamp_is_unrecognized_and_not_counted_as_a_failure(self):
        summary = analyze_lines(["2026-02-30 14:35:00 WARN auth Invalid credentials\n"])

        self.assertEqual(summary.unrecognized_count, 1)
        self.assertFalse(summary.failed_logins)

    def test_cli_accepts_utf8_bom_on_first_line(self):
        script = Path(__file__).with_name("analyze.py")
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "input.log"
            log.write_text("2026-01-10 14:35:00 INFO auth Login attempt\n", encoding="utf-8-sig")
            result = subprocess.run(
                [sys.executable, str(script), str(log)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env={**os.environ, "PYTHONIOENCODING": "utf-8"},
                check=False,
            )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("INFO: 1\n", result.stdout)
        self.assertIn("Unrecognized: 0\n", result.stdout)

    def test_cli_escapes_characters_unsupported_by_stdout(self):
        script = Path(__file__).with_name("analyze.py")
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "input.log"
            log.write_text(
                "2026-01-10 14:35:00 ERROR auth Profile lookup failed for user_\u96ea\n",
                encoding="utf-8",
            )
            result = subprocess.run(
                [sys.executable, str(script), str(log)],
                capture_output=True,
                text=True,
                encoding="cp1252",
                env={**os.environ, "PYTHONIOENCODING": "cp1252"},
                check=False,
            )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(r"Profile lookup failed for user_\u96ea (example lines: 1)", result.stdout)
        self.assertIn("Failed-login findings (threshold: 5, window: 60s):\n  None\n", result.stdout)

    def test_cli_uses_configured_failed_login_window(self):
        script = Path(__file__).with_name("analyze.py")
        log = script.with_name("sample.log")
        result = subprocess.run(
            [sys.executable, str(script), str(log), "--failed-login-window-seconds", "23"],
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Failed-login findings (threshold: 5, window: 23s):\n  None\n", result.stdout)

    def test_invalid_failed_login_options_are_rejected_by_cli(self):
        script = Path(__file__).with_name("analyze.py")
        for option in ("--failed-login-threshold", "--failed-login-window-seconds"):
            for value in ("0", "-1", "abc"):
                with self.subTest(option=option, value=value):
                    result = subprocess.run(
                        [sys.executable, str(script), "unused.log", option, value],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("must be a positive integer", result.stderr)


if __name__ == "__main__":
    unittest.main()
