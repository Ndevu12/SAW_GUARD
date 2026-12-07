#!/usr/bin/env python3
"""guard.base_scan — a finding in a file is in the base only when the base's own scan held it."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
import zipfile

from guard.__main__ import run_summary
from guard.base_scan import BaseScan
from guard.config import Config
from guard.origin import BASE_FILES, THIS_CHANGE, Change, place
from guard.summary import render

BASE_SHA = "b" * 40


def _file(path="a.js", signature="worm"):
    return {"signature_id": signature, "path": path, "severity": "high", "confidence": "confirmed"}


def _scan(*findings, any_error=False):
    return {"any_infected": True, "any_error": any_error,
            "results": [{"infected": True, "findings": list(findings)}]}


class _Git:
    """Every file holds the base's bytes except those in `changed`."""

    def __init__(self, changed=()):
        self.changed = set(changed)

    def contains(self, tip, commit):
        return None

    def branches_with(self, commit):
        return []

    def same_as_base(self, base, path):
        return path not in self.changed


def _placed(pr_findings, base, git=None):
    return [place(f, Change(base=BASE_SHA), git or _Git(), base).origin for f in pr_findings]


class TheBaseScanPlacesFindingsInFiles(unittest.TestCase):
    def test_a_finding_the_base_held_is_the_base(self):
        self.assertEqual(_placed([_file()], BaseScan(_scan(_file()))), [BASE_FILES])

    def test_one_more_than_the_base_held_is_this_change(self):
        self.assertEqual(_placed([_file(), _file()], BaseScan(_scan(_file()))), [BASE_FILES, THIS_CHANGE])

    def test_a_file_the_pull_request_changed_is_this_change_even_when_the_base_held_it(self):
        self.assertEqual(_placed([_file()], BaseScan(_scan(_file())), _Git(changed={"a.js"})), [THIS_CHANGE])

    def test_when_git_cannot_say_the_bytes_are_the_base_s_it_is_this_change(self):
        class Unknown(_Git):
            def same_as_base(self, base, path):
                return None
        self.assertEqual(_placed([_file()], BaseScan(_scan(_file())), Unknown()), [THIS_CHANGE])

    def test_another_file_or_signature_is_this_change(self):
        base = BaseScan(_scan(_file()))
        self.assertEqual(_placed([_file("b.js"), _file(signature="other")], base), [THIS_CHANGE, THIS_CHANGE])

    def test_a_history_finding_in_the_base_scan_does_not_place_a_file(self):
        self.assertEqual(_placed([_file()], BaseScan(_scan({**_file(), "commit_sha": "c" * 40}))), [THIS_CHANGE])

    def test_without_a_base_scan_or_with_odd_values_it_is_this_change(self):
        self.assertEqual(_placed([_file()], None), [THIS_CHANGE])
        for odd in ({**_file(), "path": ""}, {**_file(), "signature_id": 7}, {**_file(), "commit_sha": "x"}):
            with self.subTest(odd=odd):
                self.assertEqual(_placed([odd], BaseScan(_scan(odd))), [THIS_CHANGE])


class OnlyACompletedScanIsUsed(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.zip = os.path.join(self.folder, "base.zip")

    def _zip(self, payload):
        with zipfile.ZipFile(self.zip, "w") as archive:
            archive.writestr("latest.json", json.dumps(payload))

    def test_an_incomplete_or_malformed_scan_is_none(self):
        for payload in (_scan(_file(), any_error=True), {"results": []}, {"any_error": False, "results": "x"}):
            with self.subTest(payload=payload):
                self._zip(payload)
                self.assertIsNone(BaseScan.from_artifact(self.zip))
        self.assertIsNone(BaseScan.from_artifact(os.path.join(self.folder, "missing.zip")))
        self.assertIsNone(BaseScan.from_artifact(""))

    def test_the_summary_says_which_findings_the_base_already_had(self):
        repo = os.path.join(self.folder, "repo")
        git = ["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
        env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        run = lambda *a: subprocess.run([*git, *a], check=True, capture_output=True, text=True, env=env).stdout.strip()
        os.mkdir(repo)
        run("init", "-q")
        for name in ("a.js", "changed.js"):
            with open(os.path.join(repo, name), "w", encoding="utf-8") as fh:
                fh.write("old\n")
        run("add", "-A")
        run("commit", "-q", "-m", "base")
        base_sha = run("rev-parse", "HEAD")
        for name in ("changed.js", "new.js"):
            with open(os.path.join(repo, name), "w", encoding="utf-8") as fh:
                fh.write("new\n")
        run("add", "-A")
        run("commit", "-q", "-m", "pr")
        self._zip(_scan(_file(), _file("changed.js")))
        report = os.path.join(self.folder, "latest.json")
        with open(report, "w", encoding="utf-8") as fh:
            json.dump(_scan(_file(), _file("changed.js"), _file("new.js")), fh)
        out = os.path.join(self.folder, "summary.md")
        run_summary(Config(redacted_report=report, summary_out=out, verdict="infected", scan_rc="1",
                           base_sha=base_sha, base_ref="main", base_scan=self.zip, workspace=repo,
                           environment=os.environ))
        with open(out, encoding="utf-8") as fh:
            body = fh.read()
        findings, base = body.split("### Already in `main`")
        self.assertIn("`new.js`", findings)
        self.assertIn("`changed.js`", findings)
        self.assertIn("`a.js`", base.split("### What to do")[0])
        self.assertNotIn("`a.js`", findings)
        self.assertNotIn("No scan of", body)


class TheSummarySaysWhenNoBaseScanWasFound(unittest.TestCase):
    def test_a_missing_base_scan_is_named(self):
        body, _ = render(_scan(_file()), Config(verdict="infected", scan_rc="1", base_ref="main"),
                         base_scan_found=False)
        self.assertIn("_No scan of `main` at this pull request's base commit was found", body)

    def test_it_is_not_named_for_history_findings_only(self):
        body, _ = render(_scan({**_file(), "commit_sha": "c" * 40}),
                         Config(verdict="infected", scan_rc="1", base_ref="main"), base_scan_found=False)
        self.assertNotIn("No scan of", body)


if __name__ == "__main__":
    unittest.main()
