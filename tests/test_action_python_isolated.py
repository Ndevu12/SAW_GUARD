from __future__ import annotations

import pathlib
import re
import unittest

_ACTION = pathlib.Path(__file__).resolve().parents[1] / "action.yml"
_CALL = re.compile(r"\bpython3?\b\"?\s+(?P<flags>(?:-\w+\s+)*)")


class EveryPythonCallIgnoresTheWorkingDirectory(unittest.TestCase):
    def test_each_call_runs_isolated_or_safe_path(self):
        calls = []
        for number, line in enumerate(_ACTION.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split(" #", 1)[0]
            if code.lstrip().startswith("#") or "python-version" in code or "Set up Python" in code:
                continue
            for match in _CALL.finditer(code):
                calls.append((number, match.group("flags").split(), code.strip()))
        self.assertTrue(calls)
        for number, flags, code in calls:
            with self.subTest(line=number):
                self.assertTrue({"-I", "-P"} & set(flags), f"action.yml:{number} {code[:90]}")


if __name__ == "__main__":
    unittest.main()
