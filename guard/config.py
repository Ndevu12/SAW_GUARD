#!/usr/bin/env python3
"""The renderer's configuration — the single boundary to the environment.

Every environment variable the action passes to the renderer is declared ONCE in ``_ENV`` and
read only through :meth:`Config.from_env`; no other module touches ``os.environ``. That keeps
the ``action.yml`` ⇄ Python contract in one place (also documented for humans / local runs in
``config.env.example``), makes the renderer trivially testable (construct a ``Config``, no env
mutation), and mirrors the scanner's own "centralize env access" design.

The variable NAMES here are the source of truth for both the producer (``action.yml`` step
``env:`` blocks) and the tests.
"""
from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field, fields

# field name → environment variable name.
_ENV = {
    "redacted_report": "SAW_GUARD_REDACTED",     # scanner's REDACTED latest.json (preferred data source)
    "comment_artifact": "SAW_GUARD_COMMENT_ARTIFACT",
    "base_scan": "SAW_GUARD_BASE_SCAN",           # the base commit's own scan, zipped (from a push run)  # a fork's gate-run report, zipped (untrusted)
    "full_report": "SAW_GUARD_REPORT",           # full-evidence report.json (fallback; evidence never rendered)
    "summary_out": "SAW_GUARD_SUMMARY_OUT",       # where the shareable body is written (PR comment reuses it)
    "step_summary": "GITHUB_STEP_SUMMARY",    # the run-page step summary (GitHub-provided)
    "verdict": "SAW_GUARD_VERDICT",               # clean | suspicious | infected | "" (aborted)
    "infected": "SAW_GUARD_INFECTED",
    "suspicious": "SAW_GUARD_SUSPICIOUS",
    "findings": "SAW_GUARD_FINDINGS",
    "scan_rc": "SAW_GUARD_SCAN_RC",               # saw scan exit code: 0 clean / 1 infected / 2 usage
    "config_input": "SAW_GUARD_CONFIG_INPUT",     # the workflow's config-file input (for the repro command)
    "patches": "SAW_GUARD_PATCHES",               # "true" when saw fix wrote sab-patches/*.patch
    "remediation_report": "SAW_GUARD_REMEDIATION_REPORT",  # what `saw fix --pr --json` printed
    "github_output": "GITHUB_OUTPUT",             # the step's outputs file (GitHub-provided)
    "workspace": "GITHUB_WORKSPACE",              # the scanned checkout (GitHub-provided)
    "base_sha": "SAW_GUARD_BASE_SHA",             # a pull request's base commit, from the event
    "base_ref": "SAW_GUARD_BASE_REF",             # a pull request's base branch, from the event
    "server_url": "GITHUB_SERVER_URL",            # GitHub-provided; with the two below, links the run
    "repository": "GITHUB_REPOSITORY",
    "run_id": "GITHUB_RUN_ID",
}


@dataclass(frozen=True)
class Config:
    """The renderer's inputs, resolved from the environment exactly once."""
    redacted_report: str = ""
    comment_artifact: str = ""
    base_scan: str = ""
    full_report: str = ""
    summary_out: str = ""
    step_summary: str = ""
    verdict: str = ""
    infected: str = ""
    suspicious: str = ""
    findings: str = ""
    scan_rc: str = ""
    config_input: str = ""
    patches: str = "false"
    remediation_report: str = ""
    github_output: str = ""
    workspace: str = ""
    base_sha: str = ""
    base_ref: str = ""
    server_url: str = ""
    repository: str = ""
    run_id: str = ""
    environment: Mapping[str, str] = field(default_factory=dict, repr=False)  # for child processes

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Config":
        env = os.environ if env is None else env
        defaults = {f.name: f.default for f in fields(cls)}
        return cls(**{field: env.get(var, defaults[field]) for field, var in _ENV.items()},
                   environment=dict(env))
