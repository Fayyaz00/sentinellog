"""Check CLI findings against the labels for the original synthetic fixtures."""

import subprocess
import sys
import unittest
from pathlib import Path


class FailedLoginScenarioTests(unittest.TestCase):
    def test_default_findings_on_synthetic_logs(self):
        cases = {
            "burst": True,
            "routine_retry": False,
            "spread_out": False,
            "help_text": False,
            "alternate_wording": True,
        }
        project = Path(__file__).resolve().parent
        for scenario, expected_finding in cases.items():
            with self.subTest(scenario=scenario):
                log = project / "fixtures" / "failed_login" / f"{scenario}.txt"
                result = subprocess.run(
                    [sys.executable, str(project / "analyze.py"), str(log)],
                    capture_output=True,
                    text=True,
                    check=False,
                )

                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Unrecognized: 0\n", result.stdout)
                heading, separator, findings = result.stdout.partition(
                    "Failed-login findings (threshold: 5, window: 60s):\n"
                )
                self.assertTrue(separator, heading)
                if expected_finding:
                    self.assertIn(
                        "  auth-service: 5 matching lines (example lines: 1, 2, 3, 4, 5)\n",
                        findings,
                    )
                    self.assertIn("2026-02-03 09:15:00 to 2026-02-03 09:15:31 UTC", findings)
                else:
                    self.assertEqual(findings.strip(), "None")
