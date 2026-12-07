#!/usr/bin/env python3
"""Render the actionable, redacted findings summary (pure — no I/O).

Two hard properties (issue #10, invariant #3):

* **No raw evidence, ever.** We render a finding's *location and guidance*, never its
  ``evidence`` snippet — not even the scanner's redacted ``preview``. Full evidence stays on
  the runner and in the scanner's own redacted SARIF / ``-d`` bundle.
* **Escape untrusted values.** A finding ``path`` and the scanned ``target`` are
  attacker-controlled; they are emitted ONLY through :mod:`guard.markdown` code spans, so a
  crafted filename can neither break out of the span nor inject Markdown/HTML.

:func:`render` returns ``(markdown, should_surface)`` and touches nothing outside its inputs,
so the whole thing is unit-testable by constructing a :class:`~guard.config.Config`.
"""
from __future__ import annotations

from collections.abc import Callable

from guard.config import Config
from guard.markdown import code, plain, sanitize, yaml_dq
from guard.origin import BASE, BASE_FILES, OTHER_BRANCHES, THIS_CHANGE, Placed
from guard.report import iter_findings

_HISTORY_STEPS = ("https://github.com/Ndevu12/SAW_GUARD/blob/main/docs/REMEDIATION.md"
                  "#when-the-history-carries-it")

MARKER = "<!-- saw-guard-summary -->"  # lets the PR-comment step find & update in place


_SEVERITIES = frozenset({"critical", "high", "medium", "low"})
_CONFIDENCES = frozenset({"confirmed", "heuristic", "residue", "informational"})


def _label(value: object, known: frozenset[str]) -> str:
    """A known word as it is; anything else inside a code span."""
    return value if isinstance(value, str) and value in known else code(str(value), 20)


def _finding_line(finding: dict) -> str:
    sev = _label(finding.get("severity", ""), _SEVERITIES)
    conf = _label(finding.get("confidence", ""), _CONFIDENCES)
    sig = sanitize(str(finding.get("signature_id", "")), 80)
    path = str(finding.get("path", ""))
    line = finding.get("line")
    loc = path + (f":{int(line)}" if isinstance(line, int) else "")
    row = f"- **[{sev} · {conf}]** {code(sig)} — {code(loc)}"
    desc = finding.get("description")
    if desc:
        row += f"\n  - {plain(str(desc))}"
    return row


def _allowlist_block(findings: list[tuple[dict, dict]]) -> list[str]:
    """A copy-pasteable, signature-scoped allowlist snippet — ONE entry per finding, each
    scoped to the exact file (never a broad glob, which would let a real payload of that
    signature evade the gate elsewhere). Paths are YAML-double-quote-escaped after sanitizing,
    and no sanitized value can contain a ``` fence terminator (backticks are stripped), so the
    fenced block can't be closed early."""
    lines = ["```yaml",
             "# ONLY for a finding you've confirmed is an intentional, inert fixture.",
             "# Scope path_glob to the exact file — a broad glob lets a real payload of that",
             "# signature evade the gate anywhere under it.",
             "allowlist:"]
    seen: set[tuple[str, str]] = set()
    for _r, f in findings:
        sig = sanitize(str(f.get("signature_id", "")), 80)
        path = yaml_dq(str(f.get("path", "")))
        key = (sig, path)
        if key in seen:
            continue
        seen.add(key)
        lines.append(f'  - {{signature: {sig}, path_glob: "{path}"}}')
    lines.append("```")
    return lines


def _repro_cmd(config_input: str) -> str:
    """The local-reproduce command, shown inside a code span by the caller. ``config_input``
    is the workflow's ``config-file`` path (author-controlled, still sanitized)."""
    cfg = f" -c {sanitize(config_input, 200)}" if config_input else ""
    return f"saw scan .{cfg} --no-stream"


def _footer(out: list[str], cfg: Config) -> None:
    note = ("_Evidence is redacted here (location + guidance only). Full evidence stays on "
            "the runner via the `report` output; the uploaded SARIF and JSON artifact are the "
            "scanner's own redacted reports.")
    if cfg.patches == "true":
        note += (" The artifact's `sab-patches/*.patch` carry the fix as a diff that **removes** "
                 "the payload (so the removed lines appear in it) — apply them in a controlled "
                 "clone.")
    note += "_"
    out += ["", "---", note]


def _history_sections(placed: list[tuple[dict, Placed]], cfg: Config) -> list[str]:
    """The findings this change did not bring, each group with what it means and what to do."""
    out: list[str] = []
    base = [f for f, p in placed if p.origin == BASE]
    if base:
        branch = code(cfg.base_ref or "the base branch")
        out += ["", f"### Already in the history of {branch}", "",
                f"These are in commits already in {branch}. This pull request did not bring them "
                f"and cannot remove them; {branch} needs its history cleaned, as "
                f"[When the history carries it]({_HISTORY_STEPS}) describes. They fail every pull request "
                f"until it is.", ""]
        out += [_finding_line(f) for f in base]
    in_files = [f for f, p in placed if p.origin == BASE_FILES]
    if in_files:
        branch = code(cfg.base_ref or "the base branch")
        out += ["", f"### Already in {branch}", "",
                f"The scan of {branch} at the commit this pull request is based on found these too. "
                f"This pull request did not bring them and cannot remove them; clean them on {branch}. "
                f"They fail every pull request until it is.", ""]
        out += [_finding_line(f) for f in in_files]
    others = [(f, p) for f, p in placed if p.origin == OTHER_BRANCHES]
    if others:
        out += ["", "### Only on other branches", "",
                "These are in commits no branch being checked here holds. Clean or delete the "
                "branches named.", ""]
        for f, p in others:
            on = ", ".join(code(name) for name in p.branches) or "no branch git could name"
            out.append(f"{_finding_line(f)}\n  - on {on}")
    return out


COMMENT_LIMIT = 60000  # GitHub refuses a comment over 65536 characters
STEP_SUMMARY_LIMIT = 1_000_000  # GitHub refuses a step's summary over 1 MiB


def _cut(body: str, room: int, tail: str, size: Callable[[str], int]) -> str:
    """Cut ``body`` at a line so it and ``tail`` fit in ``room`` as ``size`` measures, closing an
    open code fence."""
    budget = room - size(tail) - size("\n```")
    kept = body
    while kept and size(kept) > budget:
        kept = kept[:max(0, len(kept) - (size(kept) - budget))].rsplit("\n", 1)[0]
    if kept.count("```") % 2:
        kept += "\n```"
    return kept + tail


def for_comment(body: str, cfg: Config, limit: int = COMMENT_LIMIT) -> str:
    """Fit ``body`` into a pull request comment: cut at a line, close an open code fence, and
    point to the run's summary for the rest. Takes the body and the configuration."""
    if len(body) <= limit:
        return body
    run = (f"{cfg.server_url}/{cfg.repository}/actions/runs/{cfg.run_id}"
           if cfg.server_url and cfg.repository and cfg.run_id.isdigit() else "")
    tail = ("\n\n_The rest is in this run's summary"
            + (f": [{sanitize(run, 300)}]({sanitize(run, 300)})" if run else "") + "._\n")
    return _cut(body, limit, tail, len)


def _utf8_size(text: str) -> int:
    return len(text.encode("utf-8", "surrogatepass"))


def for_step_summary(body: str, limit: int = STEP_SUMMARY_LIMIT) -> str:
    """Fit ``body`` into a step summary, which GitHub measures in bytes: cut at a line, close an
    open code fence, and point to the log for the rest."""
    if _utf8_size(body) <= limit:
        return body
    tail = "\n\n_The rest is in this run's log, in the step that renders the full scan report._\n"
    return _cut(body, limit, tail, _utf8_size)


def render(payload: dict | None, cfg: Config,
           where: Callable[[dict], Placed] = lambda _f: Placed(THIS_CHANGE),
           base_scan_found: bool = True) -> tuple[str, bool]:
    """Return (markdown_body, should_surface). ``should_surface`` is False only for a genuinely
    clean, completed scan — the caller then updates an existing sticky comment but neither
    creates one nor spams the step summary. ``where`` says where each finding came from."""
    verdict = (cfg.verdict or "").strip()
    aborted = payload is None or cfg.scan_rc not in ("0", "1") or bool((payload or {}).get("any_error"))

    findings = iter_findings(payload) if payload else []
    total = cfg.findings or str(len(findings))
    targets = str(len((payload or {}).get("results") or [])) or "?"

    out = [MARKER, ""]

    if aborted:
        out += [
            "## ⚠️ SAW Guard — scan could not complete (failing closed)",
            "",
            "The worm scan did not produce a verdict SAW Guard can trust (no target scanned, an "
            "errored target, an unparseable report, or a usage error), so the gate fails "
            "**closed** — a security gate must never read a non-scan as clean.",
            "",
            "**What to do**",
            "1. Check the scan step's log above for the exact cause.",
            f"2. Reproduce locally: `{_repro_cmd(cfg.config_input)}`",
            "3. Common causes: missing `actions/checkout`, a wrong `config-file` path, or a "
            "malformed config.",
        ]
        # If a partial report still carried findings, surface them too.
        if findings:
            out += ["", "### Findings seen before the abort"]
            out += [_finding_line(f) for _r, f in findings]
        _footer(out, cfg)
        return "\n".join(out) + "\n", True

    if verdict == "clean" or (not findings and verdict != "infected"):
        out += ["## ✅ SAW Guard — clean",
                "",
                f"No worm indicators across {targets} target(s)."]
        return "\n".join(out) + "\n", False

    icon, tier = ("🛑", "worm indicators found") if verdict == "infected" else ("🟡", "suspect-tier findings to review")
    out += [
        f"## {icon} SAW Guard — {tier}",
        "",
        f"**Verdict: `{sanitize(verdict or 'infected', 20)}`** · {sanitize(str(total), 10)} "
        f"finding(s) across {sanitize(targets, 10)} target(s). Here is what was found and "
        f"what to do.",
        "",
    ]
    placed = [(f, where(f)) for _r, f in findings]
    brought = [f for f, p in placed if p.origin == THIS_CHANGE]
    if brought:
        out += ["### Findings"]
        out += [_finding_line(f) for f in brought]
        if not base_scan_found and any(f.get("commit_sha") is None for f in brought):
            out += ["", f"_No scan of {code(cfg.base_ref or 'the base branch')} at this pull request's "
                        f"base commit was found, so findings in files are counted as this pull "
                        f"request's._"]
    out += _history_sections(placed, cfg)

    out += ["", "### What to do", "",
            "1. **Review each file above.** A `confirmed` finding is a decisive signature "
            "match — treat it as a live payload: remove or quarantine it. A `heuristic` "
            "(suspect) finding is a shape benign code can share — verify before acting.",
            "2. **If a finding is an intentional, inert fixture**, allowlist it in your `saw` "
            "config (scope to the exact file):"]
    out += _allowlist_block(findings)
    out += [
        f"3. **Reproduce locally:** `{_repro_cmd(cfg.config_input)}`",
        "4. **Auto-remediate:** set the action input `remediate: pr` to open a rolling "
        "`security/auto-clean` fix PR, or run `saw fix --pr .` against a local clone. "
        "(The gate stays red until the tree is actually clean.)",
    ]
    _footer(out, cfg)
    return "\n".join(out) + "\n", True
