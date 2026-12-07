#!/usr/bin/env python3
"""Where a finding came from, relative to the change being checked.

A finding from history names its commit. Git on the checkout says whether that commit is already
in the base branch, only on other branches, or brought by this change. A finding in a file is in
the base when the bytes scanned are the base commit's bytes at that path and the base commit's own
scan held it.
Anything that cannot be placed for certain counts as brought by this change.
"""
from __future__ import annotations

import os
import re
import stat
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Protocol

THIS_CHANGE = "this-change"
BASE = "base"
OTHER_BRANCHES = "other-branches"
BASE_FILES = "base-files"

_COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_BRANCHES_NAMED = 5

# The checkout is the change under test, so git reads it without running anything it configures,
# without reaching the network, and without replacements that would change what history holds.
_SETTINGS = ("core.fsmonitor=false", f"core.hooksPath={os.devnull}", "protocol.allow=never")
_STORED_HISTORY = {"GIT_NO_REPLACE_OBJECTS": "1", "GIT_GRAFT_FILE": os.devnull,
                   "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"}


class BaseFindings(Protocol):
    def holds(self, finding: dict) -> bool:
        """Whether the base commit's own scan held `finding`."""


class Ancestry(Protocol):
    def contains(self, tip: str, commit: str) -> bool | None:
        """Whether `commit` is in `tip`'s history; None when git cannot say."""

    def branches_with(self, commit: str) -> list[str]:
        """The branches whose history holds `commit`."""

    def same_as_base(self, base: str, path: str) -> bool | None:
        """Whether the file scanned at `path` is a regular file holding exactly the bytes `base`
        holds at `path`; None when git cannot say."""


@dataclass(frozen=True)
class Change:
    """What is being checked: the commit scanned, and on a pull request its base commit."""

    head: str = "HEAD"
    base: str = ""


@dataclass(frozen=True)
class Placed:
    origin: str
    branches: tuple[str, ...] = ()


def place(finding: dict, change: Change, ancestry: Ancestry,
          base_findings: BaseFindings | None = None) -> Placed:
    """Say where `finding` came from. Takes the finding, the change, git's answers and, when
    found, the base commit's own scan."""
    commit = finding.get("commit_sha")
    if commit is None:
        path = finding.get("path")
        in_base = (base_findings is not None and isinstance(path, str) and _COMMIT.fullmatch(change.base)
                   and ancestry.same_as_base(change.base, path) is True and base_findings.holds(finding))
        return Placed(BASE_FILES) if in_base else Placed(THIS_CHANGE)
    if not isinstance(commit, str) or not _COMMIT.fullmatch(commit):
        return Placed(THIS_CHANGE)
    if _COMMIT.fullmatch(change.base) and ancestry.contains(change.base, commit) is True:
        return Placed(BASE)
    if ancestry.contains(change.head, commit) is False:
        return Placed(OTHER_BRANCHES, tuple(ancestry.branches_with(commit)[:_BRANCHES_NAMED]))
    return Placed(THIS_CHANGE)


class GitAncestry:
    """Ancestry read with git from the repository at `repo`, in the environment `env` less any
    `GIT_*` variable. Each answer is asked of git once."""

    def __init__(self, repo: str, env: Mapping[str, str]) -> None:
        self._repo = repo
        self._env = {**{k: v for k, v in env.items() if not k.startswith("GIT_")}, **_STORED_HISTORY}
        self._contains: dict[tuple[str, str], bool | None] = {}
        self._branches: dict[str, list[str]] = {}
        self._shallow: bool | None = None
        self._same: dict[tuple[str, str], bool | None] = {}

    def contains(self, tip: str, commit: str) -> bool | None:
        if (tip, commit) not in self._contains:
            ran = self._git("merge-base", "--is-ancestor", commit, tip)
            answer = {0: True, 1: False}.get(ran.returncode) if ran else None
            # A shallow clone can cut a commit off from its tip, so "no" there means "unknown".
            self._contains[tip, commit] = None if answer is False and self._is_shallow() else answer
        return self._contains[tip, commit]

    def _is_shallow(self) -> bool:
        if self._shallow is None:
            ran = self._git("rev-parse", "--is-shallow-repository")
            self._shallow = not ran or ran.returncode != 0 or ran.stdout.strip() != "false"
        return self._shallow

    def same_as_base(self, base: str, path: str) -> bool | None:
        if (base, path) not in self._same:
            self._same[base, path] = self._same_bytes(base, path)
        return self._same[base, path]

    def _same_bytes(self, base: str, path: str) -> bool | None:
        # The file read must be a regular file reached by no link, so its bytes are what was
        # scanned; a file in no tree of the base, or inside a submodule, has no blob to match.
        parts = path.split("/")
        if os.path.isabs(path) or any(part in ("", ".", "..") for part in parts):
            return False
        root = os.path.realpath(self._repo)
        scanned = os.path.join(root, *parts)
        try:
            if os.path.realpath(scanned) != scanned or not stat.S_ISREG(os.lstat(scanned).st_mode):
                return False
        except OSError:
            return False
        here = self._git("hash-object", "--no-filters", "--", scanned)
        there = self._git("rev-parse", "--verify", "--quiet", f"{base}:{path}")
        if not here or here.returncode != 0 or not there:
            return None
        return there.returncode == 0 and there.stdout.strip() == here.stdout.strip()

    def branches_with(self, commit: str) -> list[str]:
        if commit not in self._branches:
            ran = self._git("for-each-ref", "--contains", commit, "--format=%(refname:short)",
                            "refs/heads", "refs/remotes")
            self._branches[commit] = ([] if not ran or ran.returncode != 0 else
                                      [name for name in ran.stdout.splitlines()
                                       if name and not name.endswith("/HEAD")])
        return list(self._branches[commit])

    def _git(self, *args: str) -> subprocess.CompletedProcess | None:
        settings = [part for setting in _SETTINGS for part in ("-c", setting)]
        try:
            return subprocess.run(["git", *settings, "-C", self._repo, *args], capture_output=True,
                                  text=True, errors="replace", timeout=60, env=self._env)
        except (OSError, subprocess.SubprocessError):
            return None
