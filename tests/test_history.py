#!/usr/bin/env python3
"""guard.history — when a finding went in, read with git, and nothing when git cannot say."""
from __future__ import annotations

import io
import os
import shutil
import subprocess
import tempfile
import unittest
import unittest.mock

from guard import history
from guard.config import Config
from guard.history import ADDED, COMMIT, FILE, FILES, LINE, GitHistory, WentIn, reported_by_saw
from guard.summary import render


def _git(repo, *args, date="2026-11-02T10:00:00+00:00"):
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date}
    return subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@t",
                           "-c", "commit.gpgsign=false", *args],
                          check=True, capture_output=True, text=True, env=env).stdout.strip()


class FindingsAreDatedByGit(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.repo, True)
        _git(self.repo, "init", "-q")
        self._write("a.js", "one\ntwo\n")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-q", "-m", "first")
        self.first = _git(self.repo, "rev-parse", "HEAD")
        self._write("a.js", "one\nTWO\n")
        _git(self.repo, "commit", "-q", "-am", "second", date="2026-11-20T10:00:00+00:00")
        self.second = _git(self.repo, "rev-parse", "HEAD")

    def _write(self, name, text):
        with open(os.path.join(self.repo, name), "w", encoding="utf-8") as fh:
            fh.write(text)

    def test_each_kind_of_finding_is_dated(self):
        dated = GitHistory(self.repo, os.environ)
        self.assertEqual(dated.went_in({"commit_sha": self.first, "path": "a.js"}),
                         WentIn(_git(self.repo, "rev-parse", "--short", self.first), "2026-11-02", COMMIT))
        self.assertEqual(dated.went_in({"path": "a.js", "line": 1}),
                         WentIn(self.first[:12], "2026-11-02", LINE))
        self.assertEqual(dated.went_in({"path": "a.js", "line": 2}),
                         WentIn(self.second[:12], "2026-11-20", LINE))
        self.assertEqual(dated.went_in({"path": "a.js"}).how, FILE)
        self.assertEqual(dated.went_in({"path": "a.js"}).date, "2026-11-20")

    def test_git_says_nothing_so_no_date_is_given(self):
        self._write("untracked.js", "x\n")
        dated = GitHistory(self.repo, os.environ)
        for finding in ({"path": "untracked.js"}, {"path": "untracked.js", "line": 1}, {"path": "../a.js"},
                        {"path": "/a.js"}, {"path": "a.js", "line": 99}, {"commit_sha": "4" * 40},
                        {"commit_sha": "x", "path": "a.js"}, {"path": 7}):
            with self.subTest(finding=finding):
                self.assertIsNone(dated.went_in(finding))

    def test_a_commit_time_no_calendar_holds_gives_no_date(self):
        self._write("a.js", "one\nTWO\nthree\n")
        _git(self.repo, "commit", "-q", "-am", "far", date="@300000000000 +0000")
        self.assertIsNone(GitHistory(self.repo, os.environ).went_in({"path": "a.js", "line": 3}))

    def test_past_its_time_budget_git_is_not_asked(self):
        dated = GitHistory(self.repo, os.environ)
        dated._deadline = 0
        self.assertIsNone(dated.went_in({"path": "a.js", "line": 1}))

    def test_in_a_shallow_clone_a_file_is_not_dated(self):
        clone = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, clone, True)
        _git(clone, "clone", "-q", "--depth=1", f"file://{self.repo}", ".")
        self.assertIsNone(GitHistory(clone, os.environ).went_in({"path": "a.js", "line": 1}))

    def test_an_inherited_git_dir_does_not_redirect_it(self):
        other = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, other, True)
        _git(other, "init", "-q")
        dated = GitHistory(self.repo, {**os.environ, "GIT_DIR": os.path.join(other, ".git")})
        self.assertEqual(dated.went_in({"path": "a.js", "line": 1}).commit, self.first[:12])

    def test_git_is_asked_at_most_a_bounded_number_of_questions(self):
        dated = GitHistory(self.repo, os.environ)
        answers = [dated.went_in({"path": "a.js", "line": n}) for n in range(1, history._QUESTIONS_AT_MOST + 5)]
        self.assertIsNone(answers[-1])


class DatingNeverCostsTheSummary(unittest.TestCase):
    def test_a_dating_failure_gives_no_date_and_warns_once(self):
        from guard.__main__ import _dating

        class Broken:
            def went_in(self, finding):
                raise RuntimeError("boom")
        dating = _dating(Broken())
        with unittest.mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertIsNone(dating({}))
            self.assertIsNone(dating({}))
        self.assertEqual(out.getvalue().count("::warning title=SAW Guard summary::"), 1)


class SawsOwnDateIsUsedWhenSawGivesOne(unittest.TestCase):
    _SHA = "a" * 40

    def _dating(self):
        from guard.__main__ import _dating

        class NoGit:
            def went_in(self, finding):
                raise AssertionError("git was asked")
        return _dating(NoGit())

    def test_saws_date_is_shown_and_git_is_not_asked(self):
        for how, shown in (("commit", COMMIT), ("added", ADDED), ("line", LINE), ("files", FILES)):
            with self.subTest(how=how):
                finding = {"went_in": {"commit": self._SHA, "date": "2026-11-02", "how": how}}
                self.assertEqual(self._dating()(finding), WentIn("a" * 12, "2026-11-02", shown))

    def test_saws_null_is_no_date_not_a_guess(self):
        self.assertIsNone(self._dating()({"path": "a.js", "went_in": None}))

    def test_anything_saw_gives_that_this_version_does_not_read_is_no_date(self):
        for went_in in ({"commit": "HEAD", "date": "2026-11-02", "how": "added"},
                        {"commit": self._SHA, "date": "2026-11-02T10:00", "how": "added"},
                        {"commit": self._SHA, "date": "2026-11-02", "how": "guessed"},
                        {"commit": self._SHA + "`", "date": "2026-11-02", "how": "added"},
                        "2026-11-02", ["x"], 1):
            with self.subTest(went_in=went_in):
                self.assertIsNone(reported_by_saw(went_in))

    def test_without_saws_date_git_is_asked(self):
        from guard.__main__ import _dating
        asked = []

        class Git:
            def went_in(self, finding):
                asked.append(finding)
                return WentIn("b" * 12, "2026-11-03", FILE)
        self.assertEqual(_dating(Git())({"path": "a.js"}).how, FILE)
        self.assertEqual(len(asked), 1)

    def test_each_kind_reads_as_its_own_label(self):
        cfg = Config(server_url="https://github.com", repository="o/r", run_id="1", scan_rc="1",
                     summary_out="", step_summary="")
        rows = []
        for how in (COMMIT, ADDED, LINE, FILE, FILES):
            body, _ = render({"verdict": "infected", "results": [{"target": "t", "findings": [
                {"signature_id": "s", "severity": "high", "confidence": "confirmed", "path": "a.js"}]}]},
                cfg, lambda _f, how=how: WentIn("c" * 12, "2026-11-04", how))
            rows.append(next(line for line in body.splitlines() if "2026-11-04" in line))
        self.assertEqual(len(set(rows)), 5, rows)
        self.assertIn("added in", rows[1])


class TheSummarySaysWhatAndWhen(unittest.TestCase):
    def test_the_category_and_date_are_shown_inert(self):
        finding = {"signature_id": "w", "path": "a.js", "line": 2, "severity": "high",
                   "confidence": "confirmed", "category": "persistence"}
        payload = {"any_infected": True, "any_error": False, "results": [{"infected": True, "findings": [finding]}]}
        body, _ = render(payload, Config(verdict="infected", scan_rc="1"),
                         lambda f: WentIn("abc1234", "2026-11-20", LINE))
        self.assertIn("  - `persistence`", body)
        self.assertIn("  - line last written in `abc1234` (2026-11-20)", body)


if __name__ == "__main__":
    unittest.main()
