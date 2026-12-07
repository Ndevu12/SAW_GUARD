#!/usr/bin/env python3
"""Where a finding came from, relative to the change being checked.

A finding from history names its commit. Git on the checkout says whether that commit is already
in the base branch, only on other branches, or brought by this change. Anything that cannot be
placed for certain counts as brought by this change, so it gates as before.
"""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from typing import Protocol

THIS_CHANGE = "this-change"
BASE = "base"
OTHER_BRANCHES = "other-branches"

_COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_BRANCHES_NAMED = 5


class Ancestry(Protocol):
    def contains(self, tip: str, commit: str) -> bool | None:
        """Whether `commit` is in `tip`'s history; None when git cannot say."""

    def branches_with(self, commit: str) -> list[str]:
        """The branches whose history holds `commit`."""


@dataclass(frozen=True)
class Change:
    """What is being checked: the commit scanned, and on a pull request its base commit."""

    head: str = "HEAD"
    base: str = ""


@dataclass(frozen=True)
class Placed:
    origin: str
    branches: tuple[str, ...] = ()


def place(finding: dict, change: Change, ancestry: Ancestry) -> Placed:
    """Say where `finding` came from. Takes the finding, the change and git's answers."""
    commit = finding.get("commit_sha")
    if not isinstance(commit, str) or not _COMMIT.fullmatch(commit):
        return Placed(THIS_CHANGE)
    if _COMMIT.fullmatch(change.base) and ancestry.contains(change.base, commit) is True:
        return Placed(BASE)
    if ancestry.contains(change.head, commit) is False:
        return Placed(OTHER_BRANCHES, tuple(ancestry.branches_with(commit)[:_BRANCHES_NAMED]))
    return Placed(THIS_CHANGE)


def only_history_this_change_did_not_bring(payload: dict | None, change: Change,
                                           ancestry: Ancestry) -> bool:
    """Tell whether every finding behind a non-clean verdict is in history this change did not
    bring. Takes the scan report, the change and git's answers. False whenever in doubt."""
    if not payload or payload.get("any_error"):
        return False
    gating = [r for r in payload.get("results") or [] if r.get("infected") or r.get("suspicious")]
    if not gating:
        return False
    findings = [f for r in gating for f in r.get("findings") or []]
    return bool(findings) and all(
        isinstance(f, dict) and place(f, change, ancestry).origin != THIS_CHANGE for f in findings)


class GitAncestry:
    """Ancestry read from the repository at `repo` with git."""

    def __init__(self, repo: str) -> None:
        self._repo = repo

    def contains(self, tip: str, commit: str) -> bool | None:
        ran = self._git("merge-base", "--is-ancestor", commit, tip)
        return {0: True, 1: False}.get(ran.returncode) if ran else None

    def branches_with(self, commit: str) -> list[str]:
        ran = self._git("for-each-ref", "--contains", commit, "--format=%(refname:short)",
                        "refs/heads", "refs/remotes")
        if not ran or ran.returncode != 0:
            return []
        return [name for name in ran.stdout.splitlines() if name and not name.endswith("/HEAD")]

    def _git(self, *args: str) -> subprocess.CompletedProcess | None:
        try:
            return subprocess.run(["git", "-C", self._repo, *args], capture_output=True, text=True,
                                  timeout=60)
        except (OSError, subprocess.SubprocessError):
            return None
