"""Record the current CLI findings on labeled synthetic login scenarios."""

import subprocess
import sys
import unittest
from pathlib import Path


class FailedLoginBaselineTests(unittest.TestCase):
    def test_default_findings_on_synthetic_logs(self):
        # Assert the observed baseline so known gaps remain visible in a passing suite.
        cases = {
            "burst": ("correct alert", True),
            "routine_retry": ("correct silence", False),
            "spread_out": ("false alert", True),
            "help_text": ("false alert", True),
            "alternate_wording": ("missed alert", False),
        }
        project = Path(__file__).resolve().parent
        for scenario, (baseline_result, expected_finding) in cases.items():
            with self.subTest(scenario=scenario, baseline_result=baseline_result):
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
                    "Failed-login findings (threshold: 5):\n"
                )
                self.assertTrue(separator, heading)
                if expected_finding:
                    self.assertIn("  auth-service: 5 matching lines", findings)
                else:
                    self.assertEqual(findings.strip(), "None")
