#!/usr/bin/env python3
"""action.yml — only the verdict gate decides whether the job is red, and it always runs once the
scan reached a verdict (issue #41)."""
from __future__ import annotations

import pathlib
import re
import unittest

from guard.__main__ import REMEDIATION_NOT_DELIVERED

_ACTION = (pathlib.Path(__file__).resolve().parents[1] / "action.yml").read_text(encoding="utf-8")


def _step(name: str) -> str:
    """The text of the step whose name starts with `name`."""
    found = re.search(rf"\n    - name: {re.escape(name)}.*?(?=\n    - name: |\Z)", _ACTION, re.S)
    assert found, name
    return found.group(0)


class TheVerdictGateDecidesAlone(unittest.TestCase):
    def test_the_gate_runs_whenever_the_scan_reached_a_verdict(self):
        self.assertIn("if: ${{ !cancelled() && steps.scan.outcome == 'success' }}",
                      _step("Enforce verdict gate"))

    def test_a_delivered_remediation_passes_its_step_and_a_broken_one_keeps_the_status(self):
        step = _step("Remediate")
        self.assertIn("came_to=$?", step)
        self.assertRegex(step, r"\n\s+0\) exit 0 ;;")
        self.assertRegex(step, rf"\n\s+{REMEDIATION_NOT_DELIVERED}\) exit \"\$rc\" ;;")
        self.assertRegex(step, r"\*\) echo \"remediation=unknown\"[^;]*?exit \"\$rc\" ;;")


if __name__ == "__main__":
    unittest.main()
