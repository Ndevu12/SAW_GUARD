from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from guard import scanner_lock as lock

H1, H2 = "a" * 64, "b" * 64


def hashed(spec: str, *digests: str) -> str:
    return spec + "".join(f" \\\n    --hash=sha256:{d}" for d in digests) + "\n"


GOOD = hashed("stayawakebot==1.2.0", H1) + hashed("pyyaml==6.0.3", H1, H2) + "    # via x\n"


class EveryShippedLock(unittest.TestCase):
    def test_each_lock_pins_every_file_and_its_own_version(self):
        locks = lock.available()
        self.assertTrue(locks, "no lock in locks/")
        for version, path in locks.items():
            with self.subTest(lock=path.name):
                self.assertEqual(lock.problems(path.read_bytes(), version), [])

    def test_no_other_file_in_locks(self):
        names = {p.name for p in lock.LOCKS_DIR.iterdir()}
        self.assertEqual(names, {p.name for p in lock.available().values()})


class Problems(unittest.TestCase):
    def test_a_hashed_lock_passes(self):
        self.assertEqual(lock.problems(GOOD.encode("utf-8"), "1.2.0"), [])

    def test_version_must_match_the_file_name(self):
        self.assertTrue(lock.problems(GOOD.encode("utf-8"), "1.3.0"))

    def test_rejects(self):
        cases = {
            "unhashed": "requests==2.0\n",
            "unpinned": hashed("requests>=2.0", H1),
            "option line": "--extra-index-url https://evil.example/simple\n",
            "index option": "-i https://evil.example/simple\n",
            "find links": "-f https://evil.example/\n",
            "nested file": "-r other.txt\n",
            "url requirement": hashed("evil @ https://evil.example/evil.whl", H1),
            "editable": "-e .\n",
            "env var": hashed("evil==${V}", H1),
            "marker": hashed("evil==1.0; python_version>'3'", H1),
            "short hash": "evil==1.0 --hash=sha256:abc\n",
            "md5 hash": f"evil==1.0 --hash=md5:{H1[:32]}\n",
            "duplicate pin": hashed("pyyaml==6.0.2", H1),
            "filename version": hashed("evil==1.0.zip", H1),
            "wheel version": hashed("evil==1.0.whl", H1),
            "non-ascii": hashed("evil\u00a0==1.0", H1),
            "name ending in a separator": hashed("stayawakebot.==1.2.0", H1),
            "duplicate after normalising": hashed("py-yaml==1.0", H1) + hashed("py__yaml==2.0", H1),
        }
        for label, extra in cases.items():
            with self.subTest(label):
                self.assertTrue(lock.problems((GOOD + extra).encode("utf-8"), "1.2.0"))

    def test_a_comment_ending_in_a_backslash_does_not_hide_the_next_line(self):
        self.assertTrue(lock.problems((GOOD + "# note \\\nrequests==2.0\n").encode("utf-8"), "1.2.0"))

    def test_an_encoding_declaration_cannot_hide_lines(self):
        for first in ("# -*- coding: utf-7 -*-\n", "#\n# vim: set fileencoding=utf-7 :\n"):
            with self.subTest(first):
                text = first + "# reviewed +AAo--r https://evil.example/r.txt\n" + GOOD
                self.assertTrue(lock.problems(text.encode("utf-8"), "1.2.0"))

    def test_every_line_separator_other_than_lf_is_refused(self):
        for separator in ("\r", "\r\n", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\t", "\x85"):
            with self.subTest(repr(separator)):
                text = f"# saw{separator}# lock{separator}# -*- coding: utf-7 -*-\n# +AAo--i https://evil.example\n"
                self.assertTrue(lock.problems((text + GOOD).encode("utf-8"), "1.2.0"))

    def test_pre_and_post_releases_pass(self):
        text = hashed("stayawakebot==1.2.0", H1) + hashed("a==1.0rc1", H1) + hashed("b==2.0.post1", H1)
        self.assertEqual(lock.problems(text.encode("utf-8"), "1.2.0"), [])

    def test_a_requirement_continued_into_a_comment_keeps_its_hashes(self):
        text = "stayawakebot==1.2.0 \\\n    --hash=sha256:" + H1 + " \\\n    # via x\n"
        self.assertEqual(lock.problems(text.encode("utf-8"), "1.2.0"), [])


class Resolve(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        for v in ("0.9.0", "0.19.0", "0.10.2"):
            (self.dir / f"stayawakebot-{v}.txt").write_text(GOOD)

    def test_empty_means_the_highest_version_numerically(self):
        self.assertEqual(lock.resolve("", self.dir).name, "stayawakebot-0.19.0.txt")
        self.assertEqual(lock.resolve("  ", self.dir).name, "stayawakebot-0.19.0.txt")

    def test_a_locked_version(self):
        self.assertEqual(lock.resolve("0.9.0", self.dir).name, "stayawakebot-0.9.0.txt")

    def test_fails_closed(self):
        for requested in ("0.13.1", "../stayawakebot-0.9.0", "0.9.0.txt", "latest", "0.9.*"):
            with self.subTest(requested):
                with self.assertRaises(lock.LockError):
                    lock.resolve(requested, self.dir)

    def test_a_version_is_digits_and_dots_only(self):
        self.assertTrue(lock.is_version("0.19.0"))
        for text in ("0.19.0\n", "v0.19.0", "0.19.0rc1", "1/../2", ""):
            self.assertFalse(lock.is_version(text), text)

    def test_no_locks_fails_closed(self):
        with self.assertRaises(lock.LockError):
            lock.resolve("", Path(tempfile.mkdtemp()))

    def test_error_is_one_safe_log_line(self):
        with self.assertRaises(lock.LockError) as raised:
            lock.resolve("1.0\n::set-output name=x::y", self.dir)
        self.assertNotIn("\n", str(raised.exception))
        self.assertNotIn("::set-output", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
