# SAW Guard — Gating & verdicts

SAW Guard gates CI on the scanner's **verdict** — `saw scan` exits `0` clean, `1` infected,
unconditionally (there is no fail-on-findings flag). The `fail-on` input picks the tier that turns
the gate red:

- **`infected`** (default) — fail only on a confirmed infection. Exactly the old behavior.
- **`suspicious`** — also fail on suspect-tier findings. The motivating case: after a payload is
  removed from the tree, the evil merge that introduced it is still in the commit graph and the
  repo scans SUSPECT — some repos want that to keep gating until history is dealt with, others
  don't.
- **`never`** — report-only: the verdict never fails the job, but the outputs and step summary
  still carry it. Useful for a scheduled sweep that feeds a notification step.

## History a pull request did not bring

On a pull request, each finding from history is placed by its commit: already in the base branch,
only on other branches, or brought by the pull request. The summary and PR comment group them that
way and say what to do. All of them fail the pull request: a red gate is the only safe answer while
the history still holds a payload.

A finding in a file names no commit. On every push, the gate keeps its scan as the
`saw-guard-base-scan` artifact; on a pull request, a finding in a file is placed in the base when
the file scanned holds exactly the base commit's bytes at that path (a regular file, reached by no
link), and the scan kept by the push of the base commit to the base branch holds the same signature
in the same file, as many times. Only such a run is used, never one a pull request can make. Without it,
or without `actions: read`, findings in files count as the pull request's, and the summary says the
base's scan was not found.

## Failing closed

Whatever the tier, SAW Guard **fails closed**: if the scan errored (e.g. an unreadable or malformed
config), scanned no target (missing `actions/checkout` or a wrong path), or hit a usage error, the
job goes **red** — even under `fail-on: never` — rather than reporting a green no-op. A security
gate must never read "nothing scanned" as "clean". To soften *those* too, use GitHub's native
soft-fail on the step:

```yaml
      - uses: Ndevu12/SAW_GUARD@7d3ef571f0094c223902fcfc500838abc46e1d7b
        continue-on-error: true    # nothing fails the job, not even a broken scan
```
