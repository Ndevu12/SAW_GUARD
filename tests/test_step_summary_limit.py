#!/usr/bin/env python3
"""guard.summary.for_step_summary — the step summary fits GitHub's 1 MiB limit, measured in bytes."""
from __future__ import annotations

import json
import os
import tempfile
import unittest

from guard.__main__ import run_summary
from guard.config import Config
from guard.summary import STEP_SUMMARY_LIMIT, for_step_summary


class TheStepSummaryFitsGitHubsLimit(unittest.TestCase):
    def test_a_long_body_of_wide_characters_is_cut_at_a_line_under_the_byte_limit(self):
        body = "head\n```yaml\n" + "- `ʼ` a finding — ü\n" * 100_000
        fitted = for_step_summary(body)
        self.assertLessEqual(len(fitted.encode("utf-8")), STEP_SUMMARY_LIMIT)
        self.assertEqual(fitted.count("```") % 2, 0)
        self.assertIn("- `ʼ` a finding — ü\n```", fitted)
        self.assertTrue(fitted.endswith("in the step that renders the full scan report._\n"))

    def test_a_body_that_fits_is_unchanged(self):
        body = "x" * STEP_SUMMARY_LIMIT
        self.assertEqual(for_step_summary(body), body)

    def test_a_single_line_too_long_still_fits(self):
        self.assertLessEqual(len(for_step_summary("é" * STEP_SUMMARY_LIMIT).encode("utf-8")),
                             STEP_SUMMARY_LIMIT)


    def test_the_summary_step_writes_a_summary_that_fits(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(lambda: [os.remove(os.path.join(folder, f)) for f in os.listdir(folder)])
        findings = [{"signature_id": "worm", "path": f"src/{'d' * 150}/{n}.js", "severity": "high",
                     "confidence": "confirmed"} for n in range(20_000)]
        report = os.path.join(folder, "latest.json")
        with open(report, "w", encoding="utf-8") as fh:
            json.dump({"any_infected": True, "results": [{"infected": True, "findings": findings}]}, fh)
        summary = os.path.join(folder, "summary")
        run_summary(Config(redacted_report=report, step_summary=summary, verdict="infected", scan_rc="1"))
        with open(summary, "rb") as fh:
            written = fh.read()
        self.assertLessEqual(len(written), STEP_SUMMARY_LIMIT + 1)
        self.assertIn(b"in the step that renders the full scan report", written)


if __name__ == "__main__":
    unittest.main()
