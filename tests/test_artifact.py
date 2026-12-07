#!/usr/bin/env python3
"""guard.artifact — a fork's gate-run report is read from its zip, never extracted."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
import zipfile

from guard.artifact import read_report
from guard.config import Config
from guard.summary import render

_FINDING = {"signature_id": "worm", "path": "a.js", "severity": "high", "confidence": "confirmed",
            "description": "@someone see https://evil.example #1"}


class AForksReportIsReadNotExtracted(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.zip = os.path.join(self.folder, "inner", "artifact.zip")
        os.mkdir(os.path.dirname(self.zip))

    def _zip(self, members: dict[str, str]):
        with zipfile.ZipFile(self.zip, "w") as archive:
            for name, data in members.items():
                archive.writestr(name, data)

    def test_only_the_report_is_read_and_nothing_is_written(self):
        report = {"any_infected": True, "results": [{"infected": True, "findings": [dict(_FINDING)]}]}
        self._zip({"latest.json": json.dumps(report), "x/../../escaped.txt": "x", "../../../e2": "x"})
        before = sorted(os.listdir(self.folder))
        payload = read_report(self.zip)
        self.assertEqual(payload["results"][0]["findings"][0]["signature_id"], "worm")
        self.assertEqual(sorted(os.listdir(self.folder)), before)
        self.assertFalse(os.path.exists(os.path.join(self.folder, "escaped.txt")))

    def test_its_descriptions_are_dropped(self):
        self._zip({"latest.json": json.dumps({"results": [{"findings": [dict(_FINDING)]}]})})
        self.assertNotIn("description", read_report(self.zip)["results"][0]["findings"][0])

    def test_no_report_or_one_too_large_or_malformed_is_none(self):
        for members in ({"other.json": "{}"}, {"latest.json": "[]"}, {"latest.json": "{"},
                        {"latest.json": json.dumps({"pad": "x" * 200})}):
            with self.subTest(members=list(members)):
                self._zip(members)
                self.assertIsNone(read_report(self.zip, limit=100))
        self.assertIsNone(read_report(os.path.join(self.folder, "missing.zip")))


class ForgedLabelsStayInert(unittest.TestCase):
    def test_an_unknown_severity_or_confidence_is_shown_as_code(self):
        finding = {"signature_id": "w", "path": "p", "severity": "[a](//evil)",
                   "confidence": "<a href=//e>"}
        body, _ = render({"any_infected": True, "results": [{"infected": True, "findings": [finding]}]},
                         Config(verdict="infected", scan_rc="1"))
        self.assertIn("**[`[a](//evil)` · `<a href=//e>`]**", body)

    def test_a_missing_label_cannot_open_the_path_to_markdown(self):
        finding = {"signature_id": "w", "confidence": "confirmed",
                   "path": "x <img src=https://e.vil/p.png> [click](https://e.vil) @octocat"}
        for severity in ("", None):
            with self.subTest(severity=severity):
                body, _ = render({"any_infected": True, "results": [{"infected": True, "findings": [
                    {**finding, "severity": severity} if severity is not None else finding]}]},
                                 Config(verdict="infected", scan_rc="1"))
                html = subprocess.run(["cmark", "--unsafe"], input=body, capture_output=True, text=True).stdout \
                    if shutil.which("cmark") else ""
                self.assertNotRegex(body, r"(?<!`)``(?!`)")
                self.assertNotIn("<img", html)
                self.assertNotIn("<a href", html)

    def test_every_label_saw_writes_reads_as_a_word(self):
        for confidence in ("confirmed", "heuristic", "residue", "informational"):
            with self.subTest(confidence=confidence):
                finding = {**_FINDING, "severity": "low", "confidence": confidence}
                body, _ = render({"any_infected": True, "results": [{"infected": True, "findings": [finding]}]},
                                 Config(verdict="infected", scan_rc="1"))
                self.assertIn(f"**[low · {confidence}]**", body)


if __name__ == "__main__":
    unittest.main()
