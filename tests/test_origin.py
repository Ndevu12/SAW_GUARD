#!/usr/bin/env python3
"""guard.origin — a finding is placed by its commit, and anything not placed for certain counts as
brought by the change (issue #42)."""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest

from guard.config import Config
from guard.markdown import code
from guard.origin import BASE, OTHER_BRANCHES, THIS_CHANGE, Change, GitAncestry, Placed, place
from guard.summary import COMMENT_LIMIT, for_comment, render

BASE_SHA, IN_BASE, ON_PR, ELSEWHERE = ("b" * 40), ("a1" * 20), ("c2" * 20), ("d3" * 20)


class _Ancestry:
    """Base holds IN_BASE; HEAD holds IN_BASE and ON_PR; ELSEWHERE is on `stale`."""

    def contains(self, tip, commit):
        held = {BASE_SHA: {IN_BASE}, "HEAD": {IN_BASE, ON_PR}}.get(tip)
        return None if held is None or commit not in (IN_BASE, ON_PR, ELSEWHERE) else commit in held

    def branches_with(self, commit):
        return ["origin/stale"] if commit == ELSEWHERE else []


def _finding(commit=None, path="f"):
    return {"signature_id": "evil-merge", "path": path, "commit_sha": commit,
            "severity": "high", "confidence": "confirmed"}


def _report(*findings):
    return {"any_error": False, "results": [{"infected": True, "findings": list(findings)}]}


PR = Change(base=BASE_SHA)


class FindingsArePlacedByTheirCommit(unittest.TestCase):
    def test_each_commit_is_placed(self):
        for commit, origin in ((IN_BASE, BASE), (ELSEWHERE, OTHER_BRANCHES), (ON_PR, THIS_CHANGE)):
            with self.subTest(commit=commit):
                self.assertEqual(place(_finding(commit), PR, _Ancestry()).origin, origin)

    def test_another_branch_is_named(self):
        self.assertEqual(place(_finding(ELSEWHERE), PR, _Ancestry()).branches, ("origin/stale",))

    def test_anything_not_placed_for_certain_is_this_change(self):
        for commit in (None, "", IN_BASE[:10], IN_BASE.upper(), 7, "4" * 40):
            with self.subTest(commit=commit):
                self.assertEqual(place(_finding(commit), PR, _Ancestry()).origin, THIS_CHANGE)

    def test_without_a_base_commit_nothing_is_base(self):
        for base in ("", "main", "HEAD"):
            with self.subTest(base=base):
                self.assertEqual(place(_finding(IN_BASE), Change(base=base), _Ancestry()).origin,
                                 THIS_CHANGE)


def _git(repo, *args):
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@t",
                           "-c", "commit.gpgsign=false", *args],
                          check=True, capture_output=True, text=True, env=env).stdout.strip()


class GitPlacesRealCommits(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp()
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", self.repo], check=False))
        _git(self.repo, "init", "-q", "-b", "main")
        _git(self.repo, "commit", "-q", "--allow-empty", "-m", "base")
        self.base = _git(self.repo, "rev-parse", "HEAD")
        _git(self.repo, "switch", "-q", "-c", "stale")
        _git(self.repo, "commit", "-q", "--allow-empty", "-m", "elsewhere")
        self.elsewhere = _git(self.repo, "rev-parse", "HEAD")
        _git(self.repo, "switch", "-q", "-c", "feature", "main")
        _git(self.repo, "commit", "-q", "--allow-empty", "-m", "pr")
        self.on_pr = _git(self.repo, "rev-parse", "HEAD")

    def test_commits_are_placed_from_the_checkout(self):
        ancestry, change = GitAncestry(self.repo, os.environ), Change(base=self.base)
        self.assertEqual(place(_finding(self.base), change, ancestry), Placed(BASE))
        self.assertEqual(place(_finding(self.elsewhere), change, ancestry),
                         Placed(OTHER_BRANCHES, ("stale",)))
        self.assertEqual(place(_finding(self.on_pr), change, ancestry), Placed(THIS_CHANGE))
        self.assertEqual(place(_finding("4" * 40), change, ancestry), Placed(THIS_CHANGE))

    def test_a_branch_name_that_is_not_utf8_is_still_named(self):
        _git(self.repo, "update-ref", "refs/heads/evil\udcff", self.elsewhere)  # the byte 0xff
        placed = place(_finding(self.elsewhere), Change(base=self.base), GitAncestry(self.repo, os.environ))
        self.assertEqual(placed.origin, OTHER_BRANCHES)
        self.assertIn("stale", placed.branches)

    def test_an_inherited_git_dir_does_not_redirect_it(self):
        other = tempfile.mkdtemp()
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", other], check=False))
        _git(other, "init", "-q")
        inherited = {**os.environ, "GIT_DIR": os.path.join(other, ".git")}
        placed = place(_finding(self.base), Change(base=self.base), GitAncestry(self.repo, inherited))
        self.assertEqual(placed, Placed(BASE))

    def test_a_replacement_cannot_move_a_commit_into_the_base(self):
        _git(self.repo, "replace", "--graft", self.base, self.elsewhere)
        self.assertEqual(place(_finding(self.elsewhere), Change(base=self.base), GitAncestry(self.repo, os.environ)).origin,
                         OTHER_BRANCHES)

    def test_in_a_shallow_clone_a_commit_not_seen_is_this_change(self):
        clone = tempfile.mkdtemp()
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", clone], check=False))
        _git(self.repo, "switch", "-q", "-c", "deeper", "feature")
        _git(self.repo, "commit", "-q", "--allow-empty", "-m", "on top")
        _git(clone, "clone", "-q", "--depth=1", "--no-single-branch", f"file://{self.repo}", ".")
        _git(clone, "switch", "-q", "deeper")
        self.assertEqual(place(_finding(self.on_pr), Change(base=self.base), GitAncestry(clone, os.environ)),
                         Placed(THIS_CHANGE))

    def test_only_a_regular_file_holding_the_base_s_bytes_is_the_base_s(self):
        _git(self.repo, "switch", "-q", "main")
        for name in ("same.js", "edit.js", "[e]dit.js", "dir/real.js", "target.js"):
            os.makedirs(os.path.dirname(os.path.join(self.repo, name)), exist_ok=True)
            with open(os.path.join(self.repo, name), "w", encoding="utf-8") as fh:
                fh.write("payload")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-q", "-m", "files")
        base = _git(self.repo, "rev-parse", "HEAD")
        with open(os.path.join(self.repo, "edit.js"), "w", encoding="utf-8") as fh:
            fh.write("other payload")
        with open(os.path.join(self.repo, "untracked.js"), "w", encoding="utf-8") as fh:
            fh.write("payload")
        os.symlink("target.js", os.path.join(self.repo, "link.js"))
        os.symlink("dir", os.path.join(self.repo, "linkdir"))
        ancestry = GitAncestry(self.repo, os.environ)
        cases = {"same.js": True, "[e]dit.js": True, "dir/real.js": True, "edit.js": False,
                 "untracked.js": False, "link.js": False, "linkdir/real.js": False, "missing.js": False,
                 "../same.js": False, "/same.js": False, "./same.js": False, "dir//real.js": False}
        for path, same in cases.items():
            with self.subTest(path=path):
                self.assertIs(ancestry.same_as_base(base, path), same)
        self.assertIsNot(ancestry.same_as_base("4" * 40, "same.js"), True)

    def test_a_file_inside_a_submodule_is_never_the_base_s(self):
        sub = os.path.join(self.repo, "sub")
        os.mkdir(sub)
        _git(sub, "init", "-q")
        with open(os.path.join(sub, "x.js"), "w", encoding="utf-8") as fh:
            fh.write("payload")
        _git(sub, "add", "-A")
        _git(sub, "commit", "-q", "-m", "sub")
        _git(self.repo, "add", "sub")
        _git(self.repo, "commit", "-q", "-m", "gitlink")
        base = _git(self.repo, "rev-parse", "HEAD")
        self.assertIs(GitAncestry(self.repo, os.environ).same_as_base(base, "sub/x.js"), False)

class GitIsAskedEachQuestionOnce(unittest.TestCase):
    def test_repeated_questions_reuse_the_answer(self):
        asked = []

        class Counting(GitAncestry):
            def _git(self, *args):
                asked.append(args[0])
                return subprocess.CompletedProcess(args, 0, "origin/a\n", "")

        ancestry = Counting(".", {})
        for _ in range(3):
            ancestry.contains("HEAD", IN_BASE)
            ancestry.branches_with(IN_BASE).append("changed by a caller")
        self.assertEqual(asked, ["merge-base", "for-each-ref"])
        self.assertEqual(ancestry.branches_with(IN_BASE), ["origin/a"])

class TheSummarySaysWhereEachCameFrom(unittest.TestCase):
    def _render(self):
        cfg = Config(base_ref="main", verdict="infected", scan_rc="1")
        payload = _report(_finding(ON_PR, "brought.js"), _finding(IN_BASE, "old"),
                          _finding(ELSEWHERE, "stale"))
        where = {ON_PR: Placed(THIS_CHANGE), IN_BASE: Placed(BASE),
                 ELSEWHERE: Placed(OTHER_BRANCHES, ("x`<img src=x>",))}
        body, _ = render(payload, cfg, lambda f: where[f["commit_sha"]])
        return body

    def test_each_group_has_its_section_and_what_to_do(self):
        body = self._render()
        self.assertIn("### Findings", body)
        self.assertIn("### Already in the history of `main`", body)
        self.assertIn("did not bring them", body)
        self.assertIn("They fail every pull request until it is.", body)
        self.assertIn("### Only on other branches", body)

    def test_a_branch_name_stays_inside_its_code_span(self):
        body = self._render()
        self.assertIn(f"on {code('x`<img src=x>')}", body)
        self.assertNotIn("x`<", body)



class TheCommentFitsGitHubsLimit(unittest.TestCase):
    def test_a_long_body_is_cut_at_a_line_and_points_to_the_run(self):
        cfg = Config(server_url="https://github.com", repository="o/r", run_id="42")
        body = "head\n```yaml\n" + "- a line of findings\n" * 5000
        fitted = for_comment(body, cfg)
        self.assertLessEqual(len(fitted), COMMENT_LIMIT)
        self.assertEqual(fitted.count("```") % 2, 0)
        self.assertTrue(fitted.endswith("[https://github.com/o/r/actions/runs/42]"
                                        "(https://github.com/o/r/actions/runs/42)._\n"))

    def test_a_body_that_fits_is_unchanged(self):
        self.assertEqual(for_comment("short\n", Config()), "short\n")


if __name__ == "__main__":
    unittest.main()
