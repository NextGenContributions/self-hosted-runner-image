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
