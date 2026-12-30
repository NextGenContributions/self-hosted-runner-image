# self-hosted-runner-image

Ubuntu 24.04 GitHub Actions self-hosted runner image (amd64 + arm64),
approximating the GitHub-hosted `ubuntu-24.04` toolset: git, gh, jq/yq
(mikefarah), Python 3, Node 22, Go, build-essential/cmake, DB clients,
and Docker/buildx/compose *clients* (no daemon), with the actions/runner
agent baked in. It is not a clone of GitHub's hosted VM image — exotic
preinstalled SDKs may be missing; extend the `Dockerfile` if your jobs
need more.

Designed to run **one fresh container per job**: a host-side loop mints a
just-in-time (JIT) ephemeral runner per job, starts a container from this
image with the single-job workload, then destroys the container. The
long-lived host never executes job steps directly. See
`container-entrypoint.sh`: the JIT workload arrives via `$JITCONFIG`
(single-job, short-lived; the long-lived GitHub token stays on the host).

## Tags and releases

Images are published to GHCR as
`ghcr.io/nextgencontributions/self-hosted-runner-image` with SemVer tags
(`1.0.0`, `1.0`, `v1.0.0`, `latest`, `sha-…`, branch names). Releases are
cut weekly (Sundays) by `.github/workflows/release.yml` — a SemVer patch
bump via `scripts/bump-version.sh` — so the Ubuntu base and toolchains get
fresh security updates on a predictable cadence regardless of feature
commits. Manual releases: `workflow_dispatch` with a bump choice.

Consumers should pin the major-minor tag (e.g. `:1.0`) and pull it during
their own maintenance window, pruning superseded tags afterwards.

The moving major tag `v1` is a *workflow-only* alias
(`uses: …/security-scan.yml@v1`); it is not an image release tag and must
not publish a package version. Only full SemVer tags (`v1.0.4`, …) trigger
image publishes. Move `v1` onto each new release commit.

## Using it

```bash
docker pull ghcr.io/nextgencontributions/self-hosted-runner-image:1.0

# One job: pass a JIT workload minted via the GitHub REST API
# (POST /repos/{owner}/{repo}/actions/runners/generate-jitconfig),
# whose response field is `encoded_jit_config`:
docker run --rm -e JITCONFIG="$ENCODED_JIT_CONFIG" \
  ghcr.io/nextgencontributions/self-hosted-runner-image:1.0
```

Recommended container flags for untrusted jobs: `--memory` cap,
`--security-opt no-new-privileges:true`, `--cap-drop=ALL`, no Docker
socket mount, no host mounts beyond a throwaway workdir, and an isolated
Docker network (`icc=false`) with egress blocked to link-local metadata
(`169.254.169.254`) and any private tailnet/VPN ranges.

No `sudo` inside jobs (deliberate: `no-new-privileges` + dropped caps),
and no Docker daemon — `docker build` / `container:` jobs need a
different runner shape.

## Local build

```bash
docker buildx build --platform linux/arm64 -t self-hosted-runner-image:local .
```

## Built-in security scanners & reusable workflow

The image ships free, open-source scanners (usable on private repos with no
license fee or cloud account): **Opengrep** (SAST), **Trivy** (SCA/IaC/secrets),
**OSV-Scanner** (dependency CVEs + HTML report), **Gitleaks** (secrets),
**zizmor** (GitHub Actions linting), **ClamAV** (`clamscan`, malware tripwire),
**Bandit + Ruff** (Python), **govulncheck + gosec** (Go), **cargo-audit +
cargo-deny** (Rust), and **npm audit + lockfile-lint** (Node).

All binaries are pinned by version + SHA256 in the `Dockerfile`. Local
databases are baked into `/opt/security-dbs/` and refreshed on every weekly
release (Trivy DB, ClamAV signatures, Opengrep rules, RustSec advisory DB);
the pinned tool versions are bumped weekly by
`.github/workflows/update-scanners.yml`, which opens a PR that CI builds and
smoke-tests before merge. Scan results are reported via
`$GITHUB_STEP_SUMMARY`, job artifacts, and exit codes — GitHub paywalls
third-party SARIF uploads on private repos, so no SARIF upload is attempted.

| Tool | DB / rules path in image |
|---|---|
| Trivy | `$TRIVY_CACHE_DIR` (`/opt/security-dbs/trivy`) |
| ClamAV | `$CLAMAV_DB_DIR` (`/opt/security-dbs/clamav`) |
| Opengrep | `$OPENGREP_RULES_DIR` (`/opt/security-dbs/opengrep-rules`) |
| cargo-audit | `$RUSTSEC_DB_DIR` (`/opt/security-dbs/rustsec-advisory-db`) |

> Note: `cargo-audit` ships no prebuilt binaries upstream, so the Dockerfile
> builds the pinned version in a builder stage and copies the binary in.
> `clamscan` loads ~1.2–1.5 GB of signatures into RAM: run `full`-profile
> jobs with at least `--memory=4g` on the host.

### Using the reusable workflow from a private repo

PR diff-scoped check (default — fast, fails on `HIGH`+ & secrets/supply-chain):

```yaml
name: Security (PR)
on: [pull_request]
jobs:
  scan:
    uses: NextGenContributions/self-hosted-runner-image/.github/workflows/security-scan.yml@v1
    with:
      runs-on: self-hosted
      profile: pr
      # Defaults: scan-scope: auto (diff on PR), fail-on-severity: high,
      #           fail-on-unrated: default (gitleaks, govulncheck, lockfile-lint, cargo-deny)
```

PR with explicit full-repo scan opt-in:

```yaml
    with:
      runs-on: self-hosted
      profile: pr
      scan-scope: full
```

Nightly / `main` full scan (critical-only gating example):

```yaml
name: Security (Full)
on:
  push:
    branches: [main]
  schedule:
    - cron: '0 3 * * *'
  workflow_dispatch: {}
jobs:
  scan:
    uses: NextGenContributions/self-hosted-runner-image/.github/workflows/security-scan.yml@v1
    with:
      runs-on: self-hosted
      profile: full
      fail-on-severity: critical   # critical | high (default) | medium | low | info | none
```

Push with diff-scoped opt-out + custom unrated toggles:

```yaml
    with:
      runs-on: self-hosted
      profile: pr
      scan-scope: diff
      fail-on-severity: medium
      fail-on-unrated: 'default,+ruff,-govulncheck'
```

Report-only / onboarding mode:

```yaml
    with:
      runs-on: self-hosted
      profile: full
      fail-on-severity: none   # replaces legacy fail-on-findings: false (still supported)
```

#### Inputs

| Input | Default | Description |
|---|---|---|
| `runs-on` | `self-hosted` | Runner label(s) to target. |
| `profile` | `pr` | `pr` = fast checks (`gitleaks`, `zizmor`, `opengrep`, language scanners); `full` = adds `trivy`, `osv-scanner`, `npm-audit`, `clamscan`. |
| `scan-scope` | `auto` | `auto` = `diff` on PR events and `full` elsewhere; `diff` = opt out to diff scan; `full` = opt in to full-repo scan. |
| `fail-on-severity` | `high` | Minimum rated severity that fails the job: `critical`, `high`, `medium`, `low`, `info` (alias `all`), or `none`. |
| `fail-on-unrated` | `default` | Controls `UNRATED` findings: `default` (`gitleaks, govulncheck, lockfile-lint, cargo-deny`, or empty when `fail-on-severity: none`), `all`, `none`, or CSV (`default,+tool,-tool`). `ruff` is warn-only by default. |
| `fail-on-findings` | `true` | Legacy master switch. `false` disables job failure (report-only). Deprecated in favor of `fail-on-severity: none`. |
| `trivy-severity` | `''` | Optional comma-separated Trivy severity filter. When empty, Trivy emits all severities and `fail-on-severity` gates. |
| `offline-db` | `true` | Use the baked weekly DBs under `/opt/security-dbs`. |

> **Migration note (`@v1`):** Existing callers with `fail-on-findings: false`
> remain report-only with no changes. Default PR runs are now diff-scoped,
> default gating is `HIGH`+ plus `{gitleaks, govulncheck, lockfile-lint,
> cargo-deny}`, and `ruff` is warn-only by default. To restore failing on every
> finding, set `fail-on-severity: info` and `fail-on-unrated: all`.

Standard ignore files are respected: `.gitleaksignore`, `.trivyignore`,
`.semgrepignore` (Opengrep), `osv-scanner.toml`, `.bandit`, `deny.toml`
(cargo-deny, when present).
