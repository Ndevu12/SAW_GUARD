#!/usr/bin/env python3
"""action.yml — only the verdict gate decides whether the job is red, and it always runs once the
scan reached a verdict (issue #41)."""
from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest

from guard.__main__ import ONLY_HISTORY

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



class HistoryAPullRequestDidNotBring(unittest.TestCase):
    """The gate step, run as GitHub runs it, on a repository whose base holds a finding."""

    def setUp(self):
        self.repo = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.repo, True)
        _git(self.repo, "init", "-q", "-b", "main")
        _git(self.repo, "commit", "-q", "--allow-empty", "-m", "base")
        self.base = _git(self.repo, "rev-parse", "HEAD")
        _git(self.repo, "switch", "-q", "-c", "pr")
        _git(self.repo, "commit", "-q", "--allow-empty", "-m", "pr")
        self.on_pr = _git(self.repo, "rev-parse", "HEAD")

    def _gate(self, *commits, fail_on_base="false", event="pull_request") -> int:
        findings = [{"signature_id": "evil-merge", "path": "p", "commit_sha": c} for c in commits]
        reports = os.path.join(self.repo, ".reports")
        os.makedirs(reports, exist_ok=True)
        pathlib.Path(reports, "latest.json").write_text(json.dumps(
            {"any_error": False, "results": [{"infected": True, "findings": findings}]}),
            encoding="utf-8")
        values = {"inputs.fail-on": "infected", "inputs.fail-on-base": fail_on_base,
                  "github.event_name": event, "steps.scan.outputs.infected": "1",
                  "steps.scan.outputs.suspicious": "0", "steps.scan.outputs.scan-rc": "1",
                  "steps.scan.outputs.verdict": "infected"}
        script = textwrap.dedent(re.search(r"\n      run: \|\n(.*)", _step("Enforce verdict gate"),
                                           re.S).group(1))
        script = re.sub(r"\$\{\{ ([^}]+?) \}\}", lambda m: values[m.group(1)], script)
        environment = {**os.environ, "GITHUB_WORKSPACE": self.repo, "SAW_GUARD_REPORTS_DIR": reports,
                       "SAW_GUARD_BASE_SHA": self.base, "GITHUB_ACTION_PATH": str(_ROOT)}
        return subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
                              env=environment, cwd=self.repo, capture_output=True, text=True,
                              timeout=60).returncode

    def test_by_default_history_in_the_base_fails_the_pull_request(self):
        self.assertEqual(self._gate(self.base, fail_on_base="true"), 1)

    def test_opted_out_only_history_in_the_base_passes(self):
        self.assertEqual(self._gate(self.base), 0)

    def test_opted_out_a_finding_the_pull_request_brought_still_fails(self):
        self.assertEqual(self._gate(self.base, self.on_pr), 1)
        self.assertEqual(self._gate(self.base, None), 1)

    def test_opted_out_a_push_still_fails(self):
        self.assertEqual(self._gate(self.base, event="push"), 1)

    def test_the_gate_asks_for_the_answer_the_command_gives(self):
        self.assertIn(f'[ "$answer" = "{ONLY_HISTORY}" ]', _step("Enforce verdict gate"))


def _git(repo: str, *args: str) -> str:
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@t",
                           "-c", "commit.gpgsign=false", *args],
                          check=True, capture_output=True, text=True, env=env).stdout.strip()

if __name__ == "__main__":
    unittest.main()
