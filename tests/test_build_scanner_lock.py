from __future__ import annotations

import importlib.util
import json
import pathlib
import unittest

_SCRIPT = pathlib.Path(__file__).resolve().parents[1] / ".github" / "scripts" / "build_scanner_lock.py"
_spec = importlib.util.spec_from_file_location("build_scanner_lock", _SCRIPT)
builder = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(builder)

COMMIT = "c" * 40
SOURCE = "pyyaml==6.0.3 \\\n    --hash=sha256:" + "a" * 64 + "\n    # via stayawakebot\n"
OURS = {"kind": "GitHub", "repository": "Ndevu12/stayAwakeBot", "workflow": "release.yml"}


def fake(files=None, publishers=None, source=SOURCE, annotated=False):
    files = files if files is not None else [
        {"filename": "stayawakebot-1.2.0-py3-none-any.whl", "packagetype": "bdist_wheel",
         "digests": {"sha256": "d" * 64}},
        {"filename": "stayawakebot-1.2.0.tar.gz", "packagetype": "sdist",
         "digests": {"sha256": "e" * 64}}]
    publishers = publishers if publishers is not None else {}

    def fetch(url: str) -> bytes:
        if url.endswith("/git/ref/tags/v1.2.0"):
            obj = ({"type": "tag", "url": "https://api.github.com/tag-object"} if annotated
                   else {"type": "commit", "sha": COMMIT})
            return json.dumps({"object": obj}).encode()
        if url == "https://api.github.com/tag-object":
            return json.dumps({"object": {"type": "commit", "sha": COMMIT}}).encode()
        if url.endswith("/stayawakebot/1.2.0/json"):
            return json.dumps({"urls": files}).encode()
        if "/integrity/" in url:
            name = url.rsplit("/", 2)[1]
            publisher = publishers.get(name, OURS)
            if publisher is None:
                raise OSError("404")
            return json.dumps({"attestation_bundles": [{"publisher": publisher}]}).encode()
        if url == f"https://raw.githubusercontent.com/Ndevu12/stayAwakeBot/{COMMIT}/requirements.lock":
            return source.encode()
        raise AssertionError(f"unexpected fetch {url}")
    return fetch


class Build(unittest.TestCase):
    def test_writes_the_source_lock_and_attested_wheels_only(self):
        text = builder.build("1.2.0", fake())
        self.assertIn("stayawakebot==1.2.0", text)
        self.assertIn("d" * 64, text)
        self.assertNotIn("e" * 64, text)
        self.assertIn(COMMIT, text)
        self.assertTrue(text.endswith(SOURCE))
        self.assertEqual(builder.problems(text.encode(), "1.2.0"), [])

    def test_follows_an_annotated_tag(self):
        self.assertIn(COMMIT, builder.build("1.2.0", fake(annotated=True)))

    def test_refuses_a_wheel_without_our_attestation(self):
        name = "stayawakebot-1.2.0-py3-none-any.whl"
        for publisher in (None, {**OURS, "repository": "someone/else"},
                          {**OURS, "workflow": "other.yml"}, {**OURS, "kind": "GitLab"}):
            with self.subTest(publisher):
                with self.assertRaises(builder.BuildError):
                    builder.build("1.2.0", fake(publishers={name: publisher}))

    def test_refuses_a_release_with_no_wheel(self):
        with self.assertRaises(builder.BuildError):
            builder.build("1.2.0", fake(files=[]))

    def test_refuses_a_source_lock_it_cannot_trust(self):
        for source in ("requests==2.0\n", "--extra-index-url https://evil.example\n" + SOURCE):
            with self.subTest(source):
                with self.assertRaises(builder.BuildError):
                    builder.build("1.2.0", fake(source=source))

    def test_refuses_a_bad_version(self):
        with self.assertRaises(builder.BuildError):
            builder.build("../1.2.0", fake())


if __name__ == "__main__":
    unittest.main()
