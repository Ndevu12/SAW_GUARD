# SAW Guard

The night-owl that hunts supply-chain worms. **SAW Guard** is a thin GitHub Action that installs
the published [`stayawakebot`](https://pypi.org/project/stayawakebot/) scanner from PyPI and runs
it against your checked-out repository, failing CI when it finds self-propagating worm indicators —
obfuscated loaders, fake fonts, VS Code auto-run tasks, and evil merges. The detection engine lives
in the package; this Action is just the CI wrapper.

## Usage

```yaml
name: SAW Guard

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  saw-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          fetch-depth: 0
      - uses: Ndevu12/SAW_GUARD@7d3ef571f0094c223902fcfc500838abc46e1d7b
        with:
          version: '0.19.0'
          config-file: config/security.yml
```

Here `7d3ef571…` is SAW Guard v0.2.0 and `3d3c42e5…` is `actions/checkout` v7.0.1. `version` pins
the saw release, 0.19.0 here. `config-file` is
your committed saw allowlist and is optional.

`fetch-depth: 0` is required for evil-merge detection (it needs the full commit graph). Deploying
this as a required check is the whole point — see the [hardening checklist](docs/HARDENING.md).

**Install and keep it current with `saw guard`.** From the `stayawakebot` package, `saw guard setup` installs this gate **SHA-pinned to the latest SAW Guard release** and proposes pin bumps via PR, and `saw guard check` verifies it is present, SHA-pinned, current, and a required check — across a single repo or a whole account/org. It is the automated path to the hardening checklist below; the snippet above is the manual equivalent.

## Inputs

| Input | Default | Description |
|-------|---------|-------------|
| `version` | `''` (newest locked) | saw (`stayawakebot`) version to install. Each version is installed from a hash lock in this action under [`locks/`](locks/), so the action's commit pin covers every file installed. A version without a lock fails. |
| `config-file` | `''` | Repo-relative path to your committed `saw` config whose `settings` and `allowlist` govern the scan — the **single source of truth**. Defaults to the conventional `config/security.yml` when your repo ships one; otherwise the scanner's built-in defaults are used. See [Configuration](docs/CONFIGURATION.md). |
| `fail-on` | `infected` | Verdict tier that turns the gate red: `infected`, `suspicious`, or `never` (report-only). See [Gating & verdicts](docs/GATING.md). |
| `fail-on-base` | `true` | On a pull request, whether findings in history it did not bring (already in the base branch, or only on other branches) fail it. The summary and PR comment say where each came from either way. See [Gating & verdicts](docs/GATING.md#history-a-pull-request-did-not-bring). |
| `require-db` | `false` | `true` passes `--require-db`: fail when the offline advisory DB is absent or corrupt instead of silently degrading to the inline seed — for gates that must not lose coverage without noticing. |
| `remediate` | `off` | `pr` runs `saw fix --pr` after an infected verdict: pushes the rolling `security/auto-clean` branch and opens/updates **one** cleanup PR per repo. The gate stays red. The `remediation` output says what it came to, and anything short of a PR is flagged on the run with its cause. See [Auto-remediation](docs/REMEDIATION.md). |
| `github-token` | workflow token | Token used by `remediate: pr` and `pr-comment`. Pass a PAT/App token if the fix PR itself must trigger your CI (events created with the default `GITHUB_TOKEN` don't). |
| `upload-sarif` | `false` | `true` uploads the scanner's **redacted** SARIF to GitHub code scanning → Security tab + **inline annotation on the exact line**. Additive: never changes the gate. Needs `security-events: write`. Degrades to a notice (never fails) when unsupported, on a fork PR, or when the permission is absent. See [Surfacing findings](docs/SURFACING_FINDINGS.md). |
| `upload-artifact` | `false` | `true` uploads the **redacted** reports (JSON + Markdown), the SARIF, and any `sab-patches/*.patch` as a run artifact. Needs no extra permission (works on forks). Never uploads the full-evidence report or the raw infected file. See [Surfacing findings](docs/SURFACING_FINDINGS.md). |
| `pr-comment` | `true` | Posts/updates **one sticky** pull-request comment with the per-finding remediation guidance. Additive. Needs `pull-requests: write`. Degrades to a notice on fork PRs / when absent. See [Surfacing findings](docs/SURFACING_FINDINGS.md). |

## Outputs

Every run exports the verdict for downstream steps (notify Slack, open an issue, …) — including
report-only runs:

| Output | Example | Description |
|--------|---------|-------------|
| `verdict` | `infected` | Overall verdict: `clean`, `suspicious`, or `infected`. |
| `infected` | `1` | Number of infected targets. |
| `suspicious` | `0` | Number of suspicious (but not infected) targets. |
| `findings` | `10` | Total findings across all targets. |
| `report` | `/tmp/…` | Path to the **full-evidence** JSON report on the runner (raw evidence — never uploaded as an artifact). |
| `sarif` | `/tmp/…` | Path to the **redacted** SARIF 2.1.0 report on the runner, or empty if the installed scanner can't emit SARIF. Upload it yourself if you'd rather scope `security-events: write` in your own workflow. |
| `remediation` | `pr` | What `remediate: pr` came to: `pr`, `fork-pr`, `patch`, `issue`, `prepared`, `skipped` or `failed`, or `unknown` when the installed scanner can't say. Empty when remediation did not run. |

On an infected/suspicious/aborted run, an **actionable, redacted** summary is appended to the job's
**step summary**, and the CI **log** shows the full findings breakdown (like a local `saw scan`).
Findings can also travel to code scanning, a run artifact, and a sticky PR comment — see
[Surfacing findings](docs/SURFACING_FINDINGS.md).

## Documentation

- **[Gating & verdicts](docs/GATING.md)** — how the `fail-on` tiers work and why SAW Guard fails closed.
- **[Surfacing findings](docs/SURFACING_FINDINGS.md)** — SARIF code scanning, evidence artifacts, the
  sticky PR comment, and the redacted CI-log report.
- **[Auto-remediation](docs/REMEDIATION.md)** — the `remediate: pr` rolling cleanup PR and its
  read-only fallbacks.
- **[Configuration](docs/CONFIGURATION.md)** — your committed `saw` config and safe allowlist scoping.
- **[Security model & hardening](docs/HARDENING.md)** — the pre-merge threat model and the hardening
  checklist; copy [`examples/saw-guard.yml`](examples/saw-guard.yml) to start.

## Versioning

SAW Guard is `0.x` (pre-1.0). In order of preference:

- **A commit SHA — `Ndevu12/SAW_GUARD@<sha>`.** The security-sound choice, so the gate's own logic can't
  change under you. This is what `saw guard setup` emits.
- **An exact release tag — `@v0.2.0`.** Reproducible; bump it deliberately.
- **A moving alias — `@v0`** (or the legacy `@v1`). Points at the latest `0.x` release, advanced as
  part of a release. Convenient, but a moving tag can change under you — prefer a SHA or an exact tag
  for anything you rely on.

There is no `v1.x` yet, so `@v1` is kept only for repos that already pin it; please migrate to a SHA
(or `@v0`). Release notes live in [CHANGELOG.md](CHANGELOG.md).

## License

MIT — see [LICENSE](LICENSE).

---

Part of the [StayAwakeBot](https://github.com/Ndevu12/stayAwakeBot) project — the source of the
scanner engine, signature database, and the wider uptime + security sentinel toolkit.
