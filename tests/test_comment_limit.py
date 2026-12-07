#!/usr/bin/env python3
"""guard.summary.for_comment — the PR comment fits GitHub's limit."""
from __future__ import annotations

import unittest

from guard.config import Config
from guard.summary import COMMENT_LIMIT, for_comment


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
