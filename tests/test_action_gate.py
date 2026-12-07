#!/usr/bin/env python3
"""action.yml — only the verdict gate decides whether the job is red, and it always runs once the
scan reached a verdict (issue #41)."""
from __future__ import annotations

import os
import pathlib
import re
import subprocess
import tempfile
import textwrap
import unittest

_ROOT = pathlib.Path(__file__).resolve().parents[1]
_ACTION = (_ROOT / "action.yml").read_text(encoding="utf-8")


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
        for outcome, saw_status, step_status in (("issue", 2, 0), ("pr", 0, 0), ("failed", 2, 2)):
            with self.subTest(outcome=outcome):
                ran, output = _remediate(outcome, saw_status)
                self.assertEqual((ran.returncode, output), (step_status, f"remediation={outcome}\n"))

    def test_an_unreadable_report_is_unknown_and_keeps_the_status(self):
        ran, output = _remediate("unreadable", 2)
        self.assertEqual((ran.returncode, output), (2, "remediation=unknown\n"))

    def test_a_crashed_reader_is_unknown_warns_and_keeps_the_status(self):
        with tempfile.TemporaryDirectory() as broken:
            os.mkdir(os.path.join(broken, "guard"))
            pathlib.Path(broken, "guard", "__init__.py").write_text("raise RuntimeError\n", encoding="utf-8")
            ran, output = _remediate("issue", 2, action_path=broken)
        self.assertEqual((ran.returncode, output), (2, "remediation=unknown\n"))
        self.assertIn("::warning title=SAW Guard remediation::could not read", ran.stdout)


def _remediate(outcome: str, saw_status: int, action_path: str = str(_ROOT)
               ) -> tuple[subprocess.CompletedProcess, str]:
    """Run the remediate step as GitHub runs a bash step, with a `saw` that reports `outcome` and
    exits `saw_status`, and SAW Guard's code from `action_path`. Returns the run and its outputs."""
    script = re.search(r"\n      run: \|\n(.*)", _step("Remediate"), re.S).group(1)
    script = textwrap.dedent(script).replace("${{ steps.scan.outputs.config }}", "")
    record = '"x"' if outcome == "unreadable" else f'{{"results": [{{"remediation": "{outcome}"}}]}}'
    with tempfile.TemporaryDirectory() as folder:
        bin_dir, output = os.path.join(folder, "bin"), os.path.join(folder, "output")
        os.mkdir(bin_dir)
        saw = os.path.join(bin_dir, "saw")
        with open(saw, "w", encoding="utf-8") as fh:
            fh.write(f"#!/bin/sh\n[ \"$2\" = -h ] && {{ echo --json; exit 0; }}\necho '{record}'\nexit {saw_status}\n")
        os.chmod(saw, 0o755)
        environment = {**os.environ, "PATH": bin_dir + os.pathsep + os.environ["PATH"],
                       "GITHUB_WORKSPACE": folder, "RUNNER_TEMP": folder, "GITHUB_OUTPUT": output,
                       "GITHUB_STEP_SUMMARY": os.path.join(folder, "summary"),
                       "GITHUB_ACTION_PATH": action_path}
        ran = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
                             env=environment, capture_output=True, text=True, timeout=60)
        return ran, pathlib.Path(output).read_text(encoding="utf-8") if os.path.exists(output) else ""


if __name__ == "__main__":
    unittest.main()
