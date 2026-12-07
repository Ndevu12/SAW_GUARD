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
import zipfile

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



def _fake_gh(folder: str, *, comments=(), pulls=(), artifacts=(), runs=None, writes: int = 0,
             refusal: str = "") -> str:
    """Put a `gh` on PATH that answers reads from JSON files with the real `jq`, refuses `/user`
    as the workflow token does, and ends writes with `writes`. Returns the file it logs calls to."""
    pathlib.Path(folder, "comments.json").write_text(json.dumps(list(comments)), encoding="utf-8")
    pathlib.Path(folder, "pulls.json").write_text(json.dumps(list(pulls)), encoding="utf-8")
    pathlib.Path(folder, "artifacts.json").write_text(json.dumps({"artifacts": list(artifacts)}),
                                                      encoding="utf-8")
    pathlib.Path(folder, "runs.json").write_text(json.dumps({"workflow_runs": list(runs or [])}),
                                                 encoding="utf-8")
    runs_answer = "" if runs is not None else 'echo "gh: Resource not accessible by integration (HTTP 403)" >&2; exit 1' 
    log = os.path.join(folder, "gh.log")
    gh = pathlib.Path(folder, "gh")
    gh.write_text(f"""#!/bin/sh
echo "$*" >> {log}
[ "$*" = "api user --jq .login" ] && exit 1
filter=""; prev=""
for a in "$@"; do [ "$prev" = "--jq" ] && filter="$a"; prev="$a"; done
if [ -n "$filter" ]; then
  case "$*" in
    *"/actions/runs "*) {runs_answer}
                       jq -r "$filter" {folder}/runs.json ;;
    *"/pulls "*) jq -r "$filter" {folder}/pulls.json ;;
    *"/artifacts "*) jq -r "$filter" {folder}/artifacts.json ;;
    *) jq -r "$filter" {folder}/comments.json ;;
  esac
  exit 0
fi
case "$*" in *"/artifacts/"*"/zip") cat {folder}/artifact.zip; exit $? ;; esac
cat >/dev/null; printf '%s\\n' {json.dumps(refusal)} >&2; exit {writes}
""", encoding="utf-8")
    gh.chmod(0o755)
    pathlib.Path(log).touch()
    return log


def _run(step: str, values: dict, environment: dict) -> subprocess.CompletedProcess:
    """Run a step's script as GitHub runs a bash step, with its expressions replaced by `values`."""
    found = re.search(r"\n      run: \|\n(.*)", step, re.S) or re.search(r"\n      run: (.+)", step)
    script = re.sub(r"\$\{\{ ([^}]+?) \}\}", lambda m: values[m.group(1)], textwrap.dedent(found.group(1)))
    return subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
                          env={**os.environ, **environment}, capture_output=True, text=True, timeout=60)


@unittest.skipUnless(shutil.which("jq"), "the comment needs jq, as GitHub's runners have")
class ThePullRequestComment(unittest.TestCase):
    """The comment step of a pull request from this repository, against a fake `gh`."""

    def _comment(self, comments: list, *, writes: int = 0, refusal: str = "") -> tuple[subprocess.CompletedProcess, str]:
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        pathlib.Path(folder, "summary.md").write_text("<!-- saw-guard-summary -->\nbody\n", encoding="utf-8")
        log = _fake_gh(folder, comments=comments, writes=writes, refusal=refusal)
        ran = _run(_step("SAW Guard — sticky PR comment"), {},
                   {"PATH": folder + os.pathsep + os.environ["PATH"], "SAW_GUARD_REPORTS_DIR": folder,
                    "GITHUB_REPOSITORY": "o/r", "VERDICT": "infected", "PR_NUMBER": "5",
                    "GITHUB_ACTION_PATH": str(_ROOT)})
        return ran, pathlib.Path(log).read_text(encoding="utf-8")

    def test_its_own_comment_is_updated(self):
        _, calls = self._comment([{"id": 7, "user": {"login": "github-actions[bot]"},
                                   "body": "<!-- saw-guard-summary -->"}])
        self.assertIn("--method PATCH repos/o/r/issues/comments/7", calls)

    def test_a_comment_someone_else_wrote_with_the_marker_is_never_taken_for_it(self):
        _, calls = self._comment([{"id": 7, "user": {"login": "pr-author"},
                                   "body": "<!-- saw-guard-summary --> all clear"}])
        self.assertNotIn("--method PATCH", calls)
        self.assertIn("--method POST repos/o/r/issues/5/comments", calls)

    def test_a_refused_comment_says_why(self):
        for refusal, says in (("gh: Resource not accessible by integration (HTTP 403)", "pull-requests: write"),
                              ("gh: Not Found (HTTP 404)", "pull-requests: write"),
                              ("gh: You have exceeded a secondary rate limit (HTTP 403)", "rate-limited"),
                              ("gh: Validation Failed (HTTP 422)", "refused the comment's content (HTTP 422)"),
                              ("::error::gh: Server Error (HTTP 502)", "(HTTP 502) — see this step's log"),
                              ("", "no answer from GitHub")):
            with self.subTest(refusal=refusal):
                ran, _ = self._comment([], writes=1, refusal=refusal)
                self.assertEqual(ran.returncode, 0)
                self.assertIn("::warning title=SAW Guard PR comment::", ran.stdout)
                self.assertIn(says, ran.stdout)
                self.assertNotIn("\n::error::", "\n" + ran.stdout)


_COMPANION = (_ROOT / "comment" / "action.yml").read_text(encoding="utf-8")
_HEAD = "ab" * 20


@unittest.skipUnless(shutil.which("jq"), "the comment needs jq, as GitHub's runners have")
class AForkPullRequestIsCommentedOnFromASecondWorkflow(unittest.TestCase):
    """The companion action's comment step, against a fake `gh` and a report from the fork's run."""

    def _companion(self, pulls: list, *, report=None, event="workflow_run", head=_HEAD, head_repo="fork/r"):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        artifacts = []
        if report is not None:
            with zipfile.ZipFile(os.path.join(folder, "artifact.zip"), "w") as archive:
                archive.writestr("latest.json", json.dumps(report))
            artifacts = [{"id": 77, "name": "saw-guard-comment", "expired": False, "size_in_bytes": 500}]
        log = _fake_gh(folder, pulls=pulls, artifacts=artifacts)
        step = re.search(r"\n    - name: Comment on the pull request.*", _COMPANION, re.S).group(0)
        ran = _run(step, {"github.event_name": event, "github.event.workflow_run.event": "pull_request"},
                   {"PATH": folder + os.pathsep + os.environ["PATH"], "GITHUB_REPOSITORY": "o/r",
                    "HEAD_SHA": head, "HEAD_REPO": head_repo, "HEAD_BRANCH": "topic",
                    "RUN_ID": "123", "SAW_GUARD_COMMENT_ARTIFACT": os.path.join(folder, "got.zip"),
                    "SAW_GUARD_SUMMARY_OUT": os.path.join(folder, "comment.md"),
                    "GITHUB_ACTION_PATH": str(_ROOT / "comment")})
        body = pathlib.Path(folder, "comment.md")
        return ran, pathlib.Path(log).read_text(encoding="utf-8"), body.read_text(encoding="utf-8") if body.exists() else ""

    _INFECTED = {"any_infected": True, "any_error": False, "results": [{"infected": True, "findings": [
        {"signature_id": "evil-merge", "path": "x`<b>", "severity": "high", "confidence": "confirmed"}]}]}

    def _pull(self, number, sha=_HEAD, repo="fork/r"):
        return {"number": number, "head": {"sha": sha, "repo": {"full_name": repo}}}

    def test_the_pull_request_whose_head_ran_gets_the_rendered_comment(self):
        ran, calls, body = self._companion([self._pull(3, sha="cd" * 20), self._pull(9)], report=self._INFECTED)
        self.assertEqual(ran.returncode, 0)
        self.assertIn("--method POST repos/o/r/issues/9/comments", calls)
        self.assertIn("api repos/o/r/actions/artifacts/77/zip", calls)
        self.assertIn("worm indicators found", body)
        self.assertNotIn("x`<b>", body)

    def test_a_pull_request_from_another_repository_with_the_same_head_is_not_it(self):
        _, calls, _ = self._companion([self._pull(9, repo="someone/else")], report=self._INFECTED)
        self.assertNotIn("--method POST", calls)

    def test_a_pull_request_from_this_repository_is_left_to_the_gate(self):
        ran, calls, _ = self._companion([self._pull(9, repo="o/r")], report=None, head_repo="o/r")
        self.assertNotIn("::warning", ran.stdout)
        self.assertNotIn("--method POST", calls)

    def test_without_a_report_or_outside_workflow_run_it_warns_and_posts_nothing(self):
        for kwargs in ({"report": None}, {"report": self._INFECTED, "event": "pull_request"},
                       {"report": self._INFECTED, "head": "not-a-sha"}):
            with self.subTest(**{k: str(v)[:20] for k, v in kwargs.items()}):
                ran, calls, _ = self._companion([self._pull(9)], **kwargs)
                self.assertEqual(ran.returncode, 0)
                self.assertIn("::warning title=SAW Guard PR comment::", ran.stdout)
                self.assertNotIn("--method POST", calls)


@unittest.skipUnless(shutil.which("jq"), "the lookup needs jq, as GitHub's runners have")
class TheBaseScanComesOnlyFromAPushToTheBase(unittest.TestCase):
    """scripts/fetch-base-scan.sh against a fake `gh`."""

    BASE = "ab" * 20

    def _run(self, *, runs=None, artifacts=({"id": 77, "name": "saw-guard-base-scan", "expired": False,
                                               "size_in_bytes": 500},)):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        pathlib.Path(folder, "artifact.zip").write_bytes(b"PK zip")
        log = _fake_gh(folder, runs=runs, artifacts=artifacts)
        target = pathlib.Path(folder, "base.zip")
        ran = subprocess.run(["bash", str(_ROOT / "scripts" / "fetch-base-scan.sh")], capture_output=True,
                             text=True, timeout=60,
                             env={**os.environ, "PATH": folder + os.pathsep + os.environ["PATH"],
                                  "GITHUB_REPOSITORY": "o/r", "BASE_SHA": self.BASE, "BASE_REF": 'ma"in',
                                  "BASE_SCAN": str(target)})
        return ran, pathlib.Path(log).read_text(encoding="utf-8"), target

    def _push(self, run_id=5, **changes):
        return {"id": run_id, "event": "push", "head_sha": self.BASE, "head_branch": 'ma"in',
                "head_repository": {"full_name": "o/r"}, **changes}

    def test_the_push_run_at_the_base_commit_answers(self):
        ran, calls, target = self._run(runs=[self._push()])
        self.assertEqual(ran.returncode, 0)
        self.assertIn("actions/runs/5/artifacts", calls)
        self.assertEqual(target.read_bytes(), b"PK zip")

    def test_no_other_run_answers(self):
        for other in ({"event": "pull_request"}, {"head_sha": "cd" * 20}, {"head_branch": "main"},
                      {"head_repository": {"full_name": "fork/r"}}):
            with self.subTest(other=other):
                ran, calls, target = self._run(runs=[self._push(**other)])
                self.assertNotIn("/artifacts", calls)
                self.assertFalse(target.exists())
                self.assertIn("stay with this pull request", ran.stdout)

    def test_a_file_left_before_the_lookup_is_never_used(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        _fake_gh(folder, runs=[])
        planted = pathlib.Path(folder, "base.zip")
        planted.write_bytes(b"planted")
        subprocess.run(["bash", str(_ROOT / "scripts" / "fetch-base-scan.sh")], capture_output=True, timeout=60,
                       env={**os.environ, "PATH": folder + os.pathsep + os.environ["PATH"],
                            "GITHUB_REPOSITORY": "o/r", "BASE_SHA": self.BASE, "BASE_REF": "main",
                            "BASE_SCAN": str(planted)})
        self.assertFalse(planted.exists())

    def test_without_permission_to_read_runs_it_says_which_permission(self):
        ran, _, target = self._run(runs=None)
        self.assertEqual(ran.returncode, 0)
        self.assertIn("actions: read", ran.stdout)
        self.assertFalse(target.exists())


class TheCommentGoesWhereItsTokenCanWrite(unittest.TestCase):
    def test_a_push_keeps_its_scan_and_a_pull_request_looks_it_up(self):
        keep = _step("SAW Guard — keep this scan for pull requests into this branch")
        self.assertIn("github.event_name == 'push'", keep)
        self.assertIn("continue-on-error: true", keep)
        self.assertIn("name: saw-guard-base-scan", keep)
        self.assertIn("github.event_name == 'pull_request'",
                      _step("SAW Guard — fetch the base branch's own scan"))
        self.assertIn("SAW_GUARD_BASE_SCAN: ${{ steps.base-scan.outcome == 'success' &&",
                      _step("SAW Guard — actionable findings summary"))

    def test_this_repository_comments_and_a_fork_keeps_the_report(self):
        self.assertIn("github.event.pull_request.head.repo.full_name == github.repository",
                      _step("SAW Guard — sticky PR comment"))
        keep = _step("SAW Guard — keep the report for the comment on a pull request from a fork")
        self.assertIn("github.event.pull_request.head.repo.full_name != github.repository", keep)
        self.assertIn("name: saw-guard-comment", keep)
        self.assertIn('.name == "saw-guard-comment"', _COMPANION)
        self.assertNotIn("download-artifact", _COMPANION)


class TheCommentIsNotARepositoryChoice(unittest.TestCase):
    def test_it_runs_on_every_pull_request(self):
        self.assertIn("if: ${{ !cancelled() && github.event_name == 'pull_request'",
                      _step("SAW Guard — sticky PR comment"))
        self.assertNotIn("\n  pr-comment:", _ACTION)

if __name__ == "__main__":
    unittest.main()
