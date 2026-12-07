#!/usr/bin/env python3
"""A scan report kept as an artifact zip by a gate run: a fork's, or the base branch's.

A fork controls its own run, so every such zip is read as untrusted: nothing is extracted to disk,
only the one member ``latest.json`` is read, within a size limit, and fields only saw may write
are dropped.
"""
from __future__ import annotations

import json
import zipfile

REPORT = "latest.json"
REPORT_LIMIT = 20_000_000


def read_report(zip_path: str, limit: int = REPORT_LIMIT) -> dict | None:
    """The report in the artifact zip at ``zip_path``, without its finding descriptions; None
    when there is no readable report."""
    try:
        with zipfile.ZipFile(zip_path) as archive:
            member = archive.getinfo(REPORT)
            if member.file_size > limit:
                return None
            with archive.open(member) as fh:
                raw = fh.read(limit + 1)
        if len(raw) > limit:
            return None
        data = json.loads(raw)
    except (OSError, KeyError, ValueError, zipfile.BadZipFile, RuntimeError, NotImplementedError):
        return None
    if not isinstance(data, dict):
        return None
    for result in data.get("results") or []:
        for finding in (result.get("findings") or []) if isinstance(result, dict) else []:
            if isinstance(finding, dict):
                finding.pop("description", None)
    return data
