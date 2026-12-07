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



@unittest.skipUnless(shutil.which("jq"), "the comment step needs jq, as GitHub's runners have")
class ThePullRequestComment(unittest.TestCase):
    """The comment step, run as GitHub runs it, against a fake `gh`."""

    def _comment(self, comments: list, *, writes: int = 0) -> tuple[subprocess.CompletedProcess, str]:
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        pathlib.Path(folder, "summary.md").write_text("<!-- saw-guard-summary -->\nbody\n", encoding="utf-8")
        pathlib.Path(folder, "comments.json").write_text(json.dumps(comments), encoding="utf-8")
        log = os.path.join(folder, "gh.log")
        gh = pathlib.Path(folder, "gh")
        gh.write_text(f"""#!/bin/sh
echo "$2 $3" >> {log}
case "$*" in
  "api user --jq .login") exit 1 ;;
  *--jq*) jq -r "$5" {folder}/comments.json ;;
  *) cat >/dev/null; exit {writes} ;;
esac
""", encoding="utf-8")
        gh.chmod(0o755)
        values = {"!cancelled() && github.event_name == 'pull_request'": "true",
                  "inputs.github-token": "t", "steps.scan.outputs.verdict": "infected",
                  "github.event.pull_request.number": "5"}
        script = textwrap.dedent(re.search(r"\n      run: \|\n(.*)", _step("SAW Guard — sticky PR comment"),
                                           re.S).group(1))
        script = re.sub(r"\$\{\{ ([^}]+?) \}\}", lambda m: values[m.group(1)], script)
        environment = {**os.environ, "PATH": folder + os.pathsep + os.environ["PATH"],
                       "SAW_GUARD_REPORTS_DIR": folder, "GITHUB_REPOSITORY": "o/r", "VERDICT": "infected",
                       "PR_NUMBER": "5"}
        ran = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
                             env=environment, capture_output=True, text=True, timeout=60)
        return ran, pathlib.Path(log).read_text(encoding="utf-8")

    def test_its_own_comment_is_updated(self):
        _, calls = self._comment([{"id": 7, "user": {"login": "github-actions[bot]"},
                                   "body": "<!-- saw-guard-summary -->"}])
        self.assertIn("--method PATCH", calls)

    def test_a_comment_someone_else_wrote_with_the_marker_is_never_taken_for_it(self):
        _, calls = self._comment([{"id": 7, "user": {"login": "pr-author"},
                                   "body": "<!-- saw-guard-summary --> all clear"}])
        self.assertNotIn("--method PATCH", calls)
        self.assertIn("--method POST", calls)

    def test_without_permission_to_comment_it_warns(self):
        ran, _ = self._comment([], writes=1)
        self.assertEqual(ran.returncode, 0)
        self.assertIn("::warning title=SAW Guard PR comment::", ran.stdout)
        self.assertIn("pull-requests: write", ran.stdout)


class TheCommentIsNotARepositoryChoice(unittest.TestCase):
    def test_it_runs_on_every_pull_request(self):
        self.assertIn("if: ${{ !cancelled() && github.event_name == 'pull_request' }}",
                      _step("SAW Guard — sticky PR comment"))
        self.assertNotIn("\n  pr-comment:", _ACTION)

if __name__ == "__main__":
    unittest.main()
