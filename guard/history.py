#!/usr/bin/env python3
"""When a finding went into the repository: as saw reports it, or read with git from the checkout.

A finding in a commit went in with that commit. A finding on a line went in with the commit that
last wrote the line. Any other finding in a file is dated by the commit that last changed the file,
and says so. In a shallow clone, or when git cannot say, a finding gets no date rather than a guess.
"""
from __future__ import annotations

import os
import re
import subprocess
import time
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone

_COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_QUESTIONS_AT_MOST = 200  # one git call each; findings past this get no date
_SECONDS_AT_MOST = 120    # all of git's time for dating; findings past it get no date

# The checkout is the change under test, so git reads it without running anything it configures,
# without reaching the network, and without replacements that would change what history holds.
_SETTINGS = ("core.fsmonitor=false", f"core.hooksPath={os.devnull}", "protocol.allow=never",
             "blame.ignoreRevsFile=")
_STORED_HISTORY = {"GIT_NO_REPLACE_OBJECTS": "1", "GIT_GRAFT_FILE": os.devnull,
                   "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"}

COMMIT = "commit"     # the finding is in this commit
ADDED = "added"       # the commit that added the text the finding matched (saw)
LINE = "line"         # the commit that last wrote the finding's line
FILE = "file"         # the commit that last changed the finding's file
FILES = "files"       # the commit that last changed a file the finding reads (saw)

_REPORTED = {"commit": COMMIT, "added": ADDED, "line": LINE, "files": FILES}


@dataclass(frozen=True)
class WentIn:
    commit: str   # abbreviated id, hex only
    date: str     # YYYY-MM-DD
    how: str      # COMMIT, ADDED, LINE, FILE or FILES


def reported_by_saw(went_in: object) -> WentIn | None:
    """saw's own `went_in` for a finding, as a WentIn. Takes the value saw gave. Returns None when
    saw could not tell (`null`) or gave anything this version does not read."""
    if not isinstance(went_in, dict):
        return None
    commit, date, how = went_in.get("commit"), went_in.get("date"), went_in.get("how")
    if not (isinstance(commit, str) and _COMMIT.fullmatch(commit) and isinstance(date, str)
            and _DATE.fullmatch(date) and how in _REPORTED):
        return None
    return WentIn(commit[:12], date, _REPORTED[how])


class GitHistory:
    """Dates findings with git from the repository at `repo`, in the environment `env` less any
    `GIT_*` variable. Each question is asked of git once; at most 200 are asked, within two
    minutes in all."""

    def __init__(self, repo: str, env: Mapping[str, str]) -> None:
        self._repo = repo
        self._env = {**{k: v for k, v in env.items() if not k.startswith("GIT_")}, **_STORED_HISTORY}
        self._answers: dict[tuple, WentIn | None] = {}
        self._shallow: bool | None = None
        self._deadline = time.monotonic() + _SECONDS_AT_MOST

    def went_in(self, finding: dict) -> WentIn | None:
        commit, path, line = finding.get("commit_sha"), finding.get("path"), finding.get("line")
        if isinstance(commit, str) and _COMMIT.fullmatch(commit):
            return self._ask(("commit", commit), lambda: self._commit(commit))
        if commit is not None or not _plain_path(path) or self._is_shallow():
            return None
        if isinstance(line, int) and not isinstance(line, bool) and line > 0:
            return self._ask(("line", path, line), lambda: self._line(path, line))
        return self._ask(("file", path), lambda: self._file(path))

    def _ask(self, key: tuple, answer) -> WentIn | None:
        if key not in self._answers:
            if len(self._answers) >= _QUESTIONS_AT_MOST:
                return None
            self._answers[key] = answer()
        return self._answers[key]

    def _commit(self, commit: str) -> WentIn | None:
        return _parsed(self._git("show", "-s", "--format=%h %cs", commit, "--"), COMMIT)

    def _file(self, path: str) -> WentIn | None:
        return _parsed(self._git("log", "-1", "--format=%h %cs", "HEAD", "--", f":(literal){path}"), FILE)

    def _line(self, path: str, line: int) -> WentIn | None:
        ran = self._git("blame", "--porcelain", "--root", "-L", f"{line},{line}", "HEAD", "--", path)
        if not ran or ran.returncode != 0:
            return None
        lines = ran.stdout.splitlines()
        commit = lines[0].split(" ", 1)[0] if lines else ""
        seconds = next((l.split(" ", 1)[1] for l in lines if l.startswith("committer-time ")), "")
        if not _COMMIT.fullmatch(commit) or "boundary" in lines or not seconds.isdigit():
            return None
        try:  # a commit can carry any time; one no calendar date holds gets no date
            date = datetime.fromtimestamp(int(seconds), timezone.utc).strftime("%Y-%m-%d")
        except (ValueError, OverflowError, OSError):
            return None
        return WentIn(commit[:12], date, LINE)

    def _is_shallow(self) -> bool:
        if self._shallow is None:
            ran = self._git("rev-parse", "--is-shallow-repository")
            self._shallow = not ran or ran.returncode != 0 or ran.stdout.strip() != "false"
        return self._shallow

    def _git(self, *args: str) -> subprocess.CompletedProcess | None:
        left = self._deadline - time.monotonic()
        if left <= 0:
            return None
        settings = [part for setting in _SETTINGS for part in ("-c", setting)]
        try:
            return subprocess.run(["git", *settings, "-C", self._repo, *args], capture_output=True,
                                  text=True, errors="replace", timeout=min(60, left), env=self._env)
        except (OSError, subprocess.SubprocessError):
            return None


def _plain_path(path: object) -> bool:
    return (isinstance(path, str) and not path.startswith("/") and "\0" not in path
            and all(part not in ("", ".", "..") for part in path.split("/")))


def _parsed(ran: subprocess.CompletedProcess | None, how: str) -> WentIn | None:
    if not ran or ran.returncode != 0:
        return None
    parts = ran.stdout.strip().split(" ")
    if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{4,64}", parts[0]) or not _DATE.fullmatch(parts[1]):
        return None
    return WentIn(parts[0], parts[1], how)
