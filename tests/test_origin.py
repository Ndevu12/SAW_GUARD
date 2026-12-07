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
from guard.origin import (BASE, OTHER_BRANCHES, THIS_CHANGE, Change, GitAncestry, Placed,
                          only_history_this_change_did_not_bring, place)
from guard.summary import render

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


def _report(*findings, any_error=False):
    return {"any_error": any_error, "results": [{"infected": True, "findings": list(findings)}]}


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


class OnlyHistoryTheChangeDidNotBring(unittest.TestCase):
    def test_every_finding_in_history_the_change_did_not_bring(self):
        self.assertTrue(only_history_this_change_did_not_bring(
            _report(_finding(IN_BASE), _finding(ELSEWHERE)), PR, _Ancestry()))

    def test_one_finding_the_change_brought_is_enough_to_say_no(self):
        for brought in (_finding(ON_PR), _finding(None), "not a finding"):
            with self.subTest(brought=brought):
                self.assertFalse(only_history_this_change_did_not_bring(
                    _report(_finding(IN_BASE), brought), PR, _Ancestry()))

    def test_no_report_an_error_or_nothing_found_says_no(self):
        for payload in (None, {}, _report(_finding(IN_BASE), any_error=True), _report(),
                        {"results": [{"infected": False, "findings": [_finding(IN_BASE)]}]}):
            with self.subTest(payload=payload):
                self.assertFalse(only_history_this_change_did_not_bring(payload, PR, _Ancestry()))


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
        ancestry, change = GitAncestry(self.repo), Change(base=self.base)
        self.assertEqual(place(_finding(self.base), change, ancestry), Placed(BASE))
        self.assertEqual(place(_finding(self.elsewhere), change, ancestry),
                         Placed(OTHER_BRANCHES, ("stale",)))
        self.assertEqual(place(_finding(self.on_pr), change, ancestry), Placed(THIS_CHANGE))
        self.assertEqual(place(_finding("4" * 40), change, ancestry), Placed(THIS_CHANGE))


class TheSummarySaysWhereEachCameFrom(unittest.TestCase):
    def _render(self, fail_on_base="true"):
        cfg = Config(base_ref="main", fail_on_base=fail_on_base, verdict="infected", scan_rc="1")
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
        self.assertIn("because `fail-on-base` is `true`", body)
        self.assertIn("### Only on other branches", body)

    def test_with_fail_on_base_false_it_says_they_do_not_fail_it(self):
        self.assertIn("so they do not fail this pull request",
                      self._render("false"))

    def test_a_branch_name_stays_inside_its_code_span(self):
        body = self._render()
        self.assertIn(f"on {code('x`<img src=x>')}", body)
        self.assertNotIn("x`<", body)


if __name__ == "__main__":
    unittest.main()
