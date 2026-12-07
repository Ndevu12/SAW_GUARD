#!/usr/bin/env python3
"""The base commit's own scan, kept by the gate's run on a push to the base branch.

A finding in a file names no commit, so it is placed in the base only when the base's whole scan
held the same finding: the same signature in the same file, counted, so a second one a pull
request adds to an infected file is still the pull request's.
"""
from __future__ import annotations

from collections import Counter

from guard.artifact import read_report
from guard.report import iter_findings


def _key(finding: dict) -> tuple[str, str] | None:
    signature, path = finding.get("signature_id"), finding.get("path")
    if finding.get("commit_sha") is not None or not isinstance(signature, str) \
            or not isinstance(path, str) or not signature or not path:
        return None
    return signature, path


class BaseScan:
    """The file findings a completed scan of the base commit held."""

    def __init__(self, payload: dict) -> None:
        keys = (_key(finding) for _result, finding in iter_findings(payload))
        self._left = Counter(key for key in keys if key)

    @classmethod
    def from_artifact(cls, zip_path: str) -> "BaseScan | None":
        """The scan in the artifact zip at ``zip_path``; None without a completed one."""
        payload = read_report(zip_path) if zip_path else None
        if payload is None or payload.get("any_error") is not False:
            return None
        try:
            return cls(payload)
        except (AttributeError, TypeError):
            return None

    def holds(self, finding: dict) -> bool:
        """Whether the base held ``finding``. Each base finding answers for one finding only."""
        key = _key(finding)
        if key is None or self._left[key] <= 0:
            return False
        self._left[key] -= 1
        return True
