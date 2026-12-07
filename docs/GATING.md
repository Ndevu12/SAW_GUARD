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

## Findings a pull request did not bring

The gate does not try to tell which findings a pull request brought. Every finding is in the
repository and fails every pull request until it is removed, so the summary and PR comment list
them all and say the repository needs remediation. A finding in a commit stays in the history until
the history is cleaned, as [When the history carries it](REMEDIATION.md#when-the-history-carries-it)
describes.

Each finding says what it flags and when it went in: the commit it is in, the commit that added
the text it matched, the commit that last wrote its line, or the commit that last changed its
files, labelled as such. A saw that reports `went_in` dates its findings itself, and a finding saw
cannot date gets none. With an older saw, SAW Guard reads the dates with git from the checkout. A
shallow checkout gives no dates; check out with `fetch-depth: 0` to have them.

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
