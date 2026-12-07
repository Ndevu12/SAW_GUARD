#!/usr/bin/env python3
"""Entrypoint / command dispatcher for the guard helpers.

Three commands, each an imperative shell around a pure renderer:

  * ``python3 -m guard summary`` (default) — render the actionable findings summary and write it to
    the step summary + the PR-comment source file (issue #10).
  * ``python3 -m guard log`` — print the redacted findings report to **stdout** for the CI log
    (issue #12).
  * ``python3 -m guard remediation`` — set the ``remediation`` output, warn when remediation fell
    short of a pull request, and say what it came to in the step summary (issue #26).
  * ``python3 -m guard report-comment`` — render the PR comment from the report in a fork's gate-run
    artifact zip, for a pull request from a fork.

Run with the repo root on ``PYTHONPATH`` (the action passes ``PYTHONPATH=$GITHUB_ACTION_PATH``).
Every effect is best-effort: the visibility layer is strictly additive, so a missing/unwritable sink
or an unreadable report must never fail the job (the action.yml steps also guard each call).
"""
from __future__ import annotations

import sys
from dataclasses import replace

from guard import remediation
from guard.artifact import read_report
from guard.config import Config
from guard.history import GitHistory, reported_by_saw
from guard.console import render_log
from guard.report import load
from guard.summary import for_comment, for_step_summary, render


def _load(cfg: Config) -> dict | None:
    """Prefer the scanner's REDACTED report as the data source (defense in depth: we never render
    evidence anyway, but if that ever regressed the redacted bundle carries no raw payload). Fall
    back to the full-evidence report only when an older scanner didn't write the ``-d`` bundle."""
    return load(cfg.redacted_report) or load(cfg.full_report)


def _write(path: str, text: str, mode: str) -> None:
    """Write/append ``text`` to ``path`` if set; never raises (an unwritable sink must not fail
    the job)."""
    if not path:
        return
    try:
        with open(path, mode, encoding="utf-8") as fh:
            fh.write(text)
    except OSError:
        pass


def _dating(history: GitHistory):
    """When each finding went in: saw's own `went_in` when saw reports one, even `null`, which is
    saw saying it cannot tell; otherwise `history.went_in`, where a finding git cannot date gets no
    date instead of costing the summary, and the first such failure is warned about."""
    warned = []

    def went_in(finding: dict):
        if "went_in" in finding:
            return reported_by_saw(finding["went_in"])
        try:
            return history.went_in(finding)
        except Exception as error:  # noqa: BLE001 — a date is never worth the summary
            if not warned:
                warned.append(True)
                print(f"::warning title=SAW Guard summary::could not date a finding ({type(error).__name__}); "
                      "the summary shows it without a date.")
            return None
    return went_in


def run_summary(cfg: Config) -> int:
    dating = _dating(GitHistory(cfg.workspace or ".", cfg.environment))
    body, surface = render(_load(cfg), cfg, dating)
    # Always write the shareable body (overwrite) — the PR-comment step reuses it, including a clean
    # body so a previously-red sticky comment updates to green.
    _write(cfg.summary_out, for_comment(body, cfg), "w")
    # Append to the run page only when there's something to act on (avoid duplicating the scanner's
    # clean inventory that the scan step already wrote).
    if surface:
        _write(cfg.step_summary, "\n" + for_step_summary(body), "a")
    return 0


def run_log(cfg: Config) -> int:
    # Print the redacted findings report to the CI log. Quietly no-op if there is no parseable
    # report (an older scanner without `-d`, or an aborted scan) — the scan step already logged why.
    payload = _load(cfg)
    if payload is not None:
        sys.stdout.write(render_log(payload))
    return 0


REMEDIATION_NOT_DELIVERED = 3


def run_remediation(cfg: Config) -> int:
    """Report what remediation came to. Takes the configuration. Returns 0 when saw delivered what
    it could, else REMEDIATION_NOT_DELIVERED."""
    report = None
    if cfg.remediation_report:
        try:
            with open(cfg.remediation_report, encoding="utf-8") as fh:
                report = fh.read()
        except OSError:
            report = ""
    came_to = remediation.read(report, patches=cfg.patches == "true")
    _write(cfg.github_output, f"remediation={came_to.outcome}\n", "a")
    warning = remediation.warning(came_to)
    if warning:
        print(warning)
    history = remediation.history_warning(came_to)
    if history:
        print(history)
    _write(cfg.step_summary, remediation.summary_line(came_to), "a")
    return 0 if remediation.delivered(came_to) else REMEDIATION_NOT_DELIVERED


def verdict_of(payload: dict | None) -> str:
    """The verdict a scan report states, or "" when there is no report to read."""
    if payload is None:
        return ""
    return ("infected" if payload.get("any_infected") is True else
            "suspicious" if payload.get("any_suspicious") is True else "clean")


def run_report_comment(cfg: Config) -> int:
    """Render the PR comment from the report in a fork's gate-run artifact, and print the verdict
    it states. Returns 0."""
    payload = read_report(cfg.comment_artifact)
    verdict = verdict_of(payload)
    stated = replace(cfg, verdict=verdict, scan_rc={"": "", "infected": "1"}.get(verdict, "0"))
    body, _ = render(payload, stated)
    _write(cfg.summary_out, for_comment(body, cfg), "w")
    print(verdict)
    return 0


_COMMANDS = {"summary": run_summary, "log": run_log, "remediation": run_remediation,
             "report-comment": run_report_comment}


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv if argv is None else argv
    command = argv[1] if len(argv) > 1 else "summary"   # bare `-m guard` == summary (back-compat)
    return _COMMANDS.get(command, run_summary)(Config.from_env())


if __name__ == "__main__":
    raise SystemExit(main())
