# Self-hosted GitHub Actions runner image: Ubuntu 24.04 (amd64 + arm64) approximating
# the GitHub-hosted ubuntu-24.04 toolset. NOT a clone of GitHub's image
# (theirs is a full VM image with many SDKs); this covers the common dev
# toolchain so ordinary checkout/script/language jobs run unmodified.
# Designed to run one fresh container per job; the image layers are never
# written by a job. Published to GHCR by .github/workflows (see README).
ARG UBUNTU_VERSION=24.04
ARG RUNNER_VERSION=2.339.1
# cargo-audit publishes no prebuilt binaries (crates.io only), so build the
# pinned version here and copy the single binary into the final stage.
FROM rust:1-slim-bookworm AS cargo-audit-builder
ARG CARGO_AUDIT_VERSION=0.23.0
RUN cargo install --locked cargo-audit --version ${CARGO_AUDIT_VERSION} --root /opt/cargo-audit
FROM ubuntu:${UBUNTU_VERSION}@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
# Downstream hosts may exempt this image from weekly prune via this label.
LABEL org.oracle-vm.keep="true"

ARG RUNNER_VERSION
ARG DEBIAN_FRONTEND=noninteractive

# --- Pinned security scanners (free/OSI for private repos; see README).
# Versions + per-arch SHA256 are bumped by .github/workflows/update-scanners.yml.
ARG OPENGREP_VERSION=2.2.0
ARG OPENGREP_SHA256_AMD64=c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74
ARG OPENGREP_SHA256_ARM64=135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256_AMD64=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
ARG TRIVY_SHA256_ARM64=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
ARG OSV_SCANNER_VERSION=2.8.1
ARG OSV_SCANNER_SHA256_AMD64=57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f
ARG OSV_SCANNER_SHA256_ARM64=883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc
ARG BETTERLEAKS_VERSION=2.0.3
ARG BETTERLEAKS_SHA256_AMD64=08300905d9c526a19712779ba05084a734ed9fdcc633da72a8ec4a708a6ba2ac
ARG BETTERLEAKS_SHA256_ARM64=8790663ed57553f56aa8b750773c745fc900a5bf88055a224317fea37f096927
ARG ZIZMOR_VERSION=1.33.1
ARG ZIZMOR_SHA256_AMD64=3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43
ARG ZIZMOR_SHA256_ARM64=aa487c792a7cbbe86e4f8dccd3b66de33b3b51813c090aaa0842d7ea08a3fc35
ARG CARGO_DENY_VERSION=0.22.3
ARG CARGO_DENY_SHA256_AMD64=f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c
ARG CARGO_DENY_SHA256_ARM64=7058ed596d0c395c793f8b9da2a5f9c1701bcf80988bead0e3774b30fc15b68d
ARG GOSEC_VERSION=2.31.0
ARG GOSEC_SHA256_AMD64=2b7a0a078ae4a524459181d8eec8fb993a171c6038ffc9c0b3e8d2223f0e5cf0
ARG GOSEC_SHA256_ARM64=719f8c98eebda2107dcf1a4f8140468f59e50dee786bd2d0c919b58d7784078f
ARG BANDIT_VERSION=1.9.4
ARG RUFF_VERSION=0.17.8
ARG GOVULNCHECK_VERSION=1.11.0
ARG LOCKFILE_LINT_VERSION=5.1.2

ARG TARGETARCH
RUN case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
      arm64) DARCH=aarch64; YQ_ARCH=arm64 ;; \
      amd64) DARCH=x86_64; YQ_ARCH=amd64 ;; \
      *) echo "unsupported arch" >&2; exit 1 ;; \
    esac \
    && apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl wget git git-lfs jq zip unzip tar xz-utils \
      bzip2 zstd openssl openssh-client gnupg lsb-release locales \
      iproute2 iputils-ping net-tools procps psmisc \
      python3 python3-pip python3-venv pipx \
      golang-go \
      docker-buildx docker-compose-v2 \
      postgresql-client default-mysql-client redis-tools \
      build-essential pkg-config cmake ninja-build clamav \
      libssl-dev libffi-dev \
    && locale-gen en_US.UTF-8 \
    && curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key \
       | gpg --dearmor -o /usr/share/keyrings/nodesource.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" \
       > /etc/apt/sources.list.d/nodesource.list \
    && apt-get update && apt-get install -y --no-install-recommends nodejs \
    && curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg \
       | dd of=/usr/share/keyrings/githubcli-archive-keyring.gpg \
    && chmod 0644 /usr/share/keyrings/githubcli-archive-keyring.gpg \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" \
       > /etc/apt/sources.list.d/github-cli.list \
    && apt-get update && apt-get install -y --no-install-recommends gh \
    && curl -fsSL -o /tmp/docker.tgz https://download.docker.com/linux/static/stable/${DARCH}/docker-27.3.1.tgz \
    && case "$DARCH" in \
         aarch64) echo "4da6a6c7502b7ab561675a5ff5ac192d9b49d76d0b8847cf17ade246122279f4  /tmp/docker.tgz" ;; \
         x86_64) echo "9b4f6fe406e50f9085ee474c451e2bb5adb119a03591f467922d3b4e2ddf31d3  /tmp/docker.tgz" ;; \
       esac | sha256sum -c - \
    && tar xzf /tmp/docker.tgz -C /tmp docker/docker \
    && install -m 0755 /tmp/docker/docker /usr/local/bin/docker \
    && curl -fsSL -o /usr/local/bin/yq "https://github.com/mikefarah/yq/releases/download/v4.44.5/yq_linux_${YQ_ARCH}" \
    && case "$YQ_ARCH" in \
         arm64) echo "8205dd975725cd13bf8ecb03a9ef48ef64fdffdbf2e23cbdd7a4462c5e386211  /usr/local/bin/yq" ;; \
         amd64) echo "638c4b251c49201fc94b598834b715f8f1c6e9b1854d2820772d2c79f0289002  /usr/local/bin/yq" ;; \
       esac | sha256sum -c - \
    && chmod 0755 /usr/local/bin/yq \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# x86_64 (amd64) runtime libs: Android SDK/NDK tools (clang, aapt2, cmake) are
# x86_64-only prebuilts. On an arm64 host the kernel binfmt runs them through
# qemu-x86_64; they still need the amd64 dynamic loader and libc/libstdc++
# inside this image. Native amd64 builds skip this step entirely (no need).
# On arm64, ports.ubuntu.com (the default arm64 source) carries no amd64
# packages: pin it to arm64 and add an arch-scoped archive.ubuntu.com source.
RUN if [ "$(dpkg --print-architecture)" = arm64 ]; then \
      set -eu; \
      grep -q '^Architectures:' /etc/apt/sources.list.d/ubuntu.sources \
        || sed -i '/^Types: deb/a Architectures: arm64' /etc/apt/sources.list.d/ubuntu.sources; \
      printf '%s\n' \
        'Types: deb' \
        'URIs: http://archive.ubuntu.com/ubuntu/' \
        'Suites: noble noble-updates noble-security' \
        'Components: main universe' \
        'Architectures: amd64' \
        'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg' \
        > /etc/apt/sources.list.d/ubuntu-amd64.sources; \
      dpkg --add-architecture amd64; \
      apt-get update; \
      apt-get install -y --no-install-recommends \
        libc6:amd64 libstdc++6:amd64 libgcc-s1:amd64 libtinfo6:amd64 libxml2:amd64 zlib1g:amd64; \
      ln -sf /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 /lib64/ld-linux-x86-64.so.2; \
      apt-get clean; rm -rf /var/lib/apt/lists/*; \
    fi

# actions/runner agent, baked in so containers start without downloads.
# SHA256 per arch for RUNNER_VERSION (update together with the version):
#   arm64 e281e58381a03c67a5f4387b0323ac57c879e24872a46e14570b1ef0690f49d0
#   amd64 54f810059f43463d2caf9d57fec2fc04fab8f57fd207c6d77be57ff7f07ba11f
RUN case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
      arm64) RARCH=arm64; RSHA=e281e58381a03c67a5f4387b0323ac57c879e24872a46e14570b1ef0690f49d0 ;; \
      amd64) RARCH=x64; RSHA=54f810059f43463d2caf9d57fec2fc04fab8f57fd207c6d77be57ff7f07ba11f ;; \
      *) echo "unsupported arch" >&2; exit 1 ;; \
    esac \
    && curl -fsSL -o /tmp/runner.tar.gz \
      "https://github.com/actions/runner/releases/download/v${RUNNER_VERSION}/actions-runner-linux-${RARCH}-${RUNNER_VERSION}.tar.gz" \
    && echo "${RSHA}  /tmp/runner.tar.gz" | sha256sum -c - \
    && mkdir -p /opt/actions-runner \
    && tar xzf /tmp/runner.tar.gz -C /opt/actions-runner \
    && rm -f /tmp/runner.tar.gz \
    && /opt/actions-runner/bin/installdependencies.sh \
    && apt-get clean && rm -rf /var/lib/apt/lists/*


# --- Security scanners (pinned binaries, verified by SHA256) ---
COPY --from=cargo-audit-builder /opt/cargo-audit/bin/cargo-audit /usr/local/bin/cargo-audit
RUN set -eu; \
    case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
      arm64) ARCH=arm64; OG=opengrep_linux_aarch64; OG_SHA=${OPENGREP_SHA256_ARM64}; \
             TV=Linux-ARM64; TV_SHA=${TRIVY_SHA256_ARM64}; BL=linux_arm64; BL_SHA=${BETTERLEAKS_SHA256_ARM64}; \
             ZZ=aarch64-unknown-linux-gnu; ZZ_SHA=${ZIZMOR_SHA256_ARM64}; \
             CD=aarch64-unknown-linux-musl; CD_SHA=${CARGO_DENY_SHA256_ARM64}; GS=arm64; GS_SHA=${GOSEC_SHA256_ARM64}; \
             OSV_SHA=${OSV_SCANNER_SHA256_ARM64} ;; \
      amd64) ARCH=amd64; OG=opengrep_linux_x86; OG_SHA=${OPENGREP_SHA256_AMD64}; \
             TV=Linux-64bit; TV_SHA=${TRIVY_SHA256_AMD64}; BL=linux_x64; BL_SHA=${BETTERLEAKS_SHA256_AMD64}; \
             ZZ=x86_64-unknown-linux-gnu; ZZ_SHA=${ZIZMOR_SHA256_AMD64}; \
             CD=x86_64-unknown-linux-musl; CD_SHA=${CARGO_DENY_SHA256_AMD64}; GS=amd64; GS_SHA=${GOSEC_SHA256_AMD64}; \
             OSV_SHA=${OSV_SCANNER_SHA256_AMD64} ;; \
      *) echo "unsupported arch" >&2; exit 1 ;; \
    esac; \
    dl() { curl -fsSL -o "/tmp/$1" "$2"; echo "$3  /tmp/$1" | sha256sum -c -; }; \
    dl opengrep "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/${OG}" "$OG_SHA" \
      && install -m 0755 /tmp/opengrep /usr/local/bin/opengrep; \
    dl trivy.tgz "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${TV}.tar.gz" "$TV_SHA" \
      && tar xzf /tmp/trivy.tgz -C /tmp trivy && install -m 0755 /tmp/trivy /usr/local/bin/trivy; \
    dl osv-scanner "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_${ARCH}" "$OSV_SHA" \
      && install -m 0755 /tmp/osv-scanner /usr/local/bin/osv-scanner; \
    dl betterleaks.tgz "https://github.com/betterleaks/betterleaks/releases/download/v${BETTERLEAKS_VERSION}/betterleaks_${BETTERLEAKS_VERSION}_${BL}.tar.gz" "$BL_SHA" \
      && tar xzf /tmp/betterleaks.tgz -C /tmp betterleaks && install -m 0755 /tmp/betterleaks /usr/local/bin/betterleaks; \
    dl zizmor.tgz "https://github.com/zizmorcore/zizmor/releases/download/v${ZIZMOR_VERSION}/zizmor-${ZZ}.tar.gz" "$ZZ_SHA" \
      && tar xzf /tmp/zizmor.tgz -C /tmp zizmor && install -m 0755 /tmp/zizmor /usr/local/bin/zizmor; \
    dl cargo-deny.tgz "https://github.com/EmbarkStudios/cargo-deny/releases/download/${CARGO_DENY_VERSION}/cargo-deny-${CARGO_DENY_VERSION}-${CD}.tar.gz" "$CD_SHA" \
      && tar xzf /tmp/cargo-deny.tgz -C /tmp --strip-components=1 "cargo-deny-${CARGO_DENY_VERSION}-${CD}/cargo-deny" \
      && install -m 0755 /tmp/cargo-deny /usr/local/bin/cargo-deny; \
    dl gosec.tgz "https://github.com/securego/gosec/releases/download/v${GOSEC_VERSION}/gosec_${GOSEC_VERSION}_linux_${GS}.tar.gz" "$GS_SHA" \
      && tar xzf /tmp/gosec.tgz -C /tmp gosec && install -m 0755 /tmp/gosec /usr/local/bin/gosec; \
    rm -f /tmp/opengrep /tmp/trivy.tgz /tmp/trivy /tmp/osv-scanner /tmp/betterleaks.tgz /tmp/betterleaks \
          /tmp/zizmor.tgz /tmp/zizmor /tmp/cargo-deny.tgz /tmp/cargo-deny /tmp/gosec.tgz /tmp/gosec

# Language-specific scanners: pinned Python venv, Go tools, npm lockfile-lint.
RUN set -eu; \
    python3 -m venv /opt/security-venv \
    && /opt/security-venv/bin/pip install --no-cache-dir \
         "bandit==${BANDIT_VERSION}" "ruff==${RUFF_VERSION}" \
    && ln -s /opt/security-venv/bin/bandit /usr/local/bin/bandit \
    && ln -s /opt/security-venv/bin/ruff /usr/local/bin/ruff \
    && GOBIN=/usr/local/bin GOFLAGS=-mod=mod go install "golang.org/x/vuln/cmd/govulncheck@v${GOVULNCHECK_VERSION}" \
    && npm install --prefix /opt/security-node --ignore-scripts "lockfile-lint@${LOCKFILE_LINT_VERSION}" \
    && ln -s /opt/security-node/node_modules/.bin/lockfile-lint /usr/local/bin/lockfile-lint \
    && rm -rf /root/.cache /root/go/pkg/mod /opt/security-node/node_modules/.cache \
    && npm cache clean --force || true

# Job user. No sudoers entry: jobs run under no-new-privileges with all caps
# dropped, so sudo could not elevate anyway — see docs/self-hosted-runner.md.
RUN groupadd -g 1001 runner \
    && useradd -m -u 1001 -g runner -s /bin/bash runner \
    && chown -R runner:runner /opt/actions-runner


# --- Baked security databases (refreshed weekly via cache-bust arg) ---
# SECURITY_DB_REFRESH is passed a unique value (run id / date) by
# docker-publish.yml so only this layer rebuilds on the weekly release.
ARG SECURITY_DB_REFRESH=static
RUN echo "Refreshing security databases: ${SECURITY_DB_REFRESH}" \
    && mkdir -p /opt/security-dbs/trivy /opt/security-dbs/clamav \
                /opt/security-dbs/opengrep-rules /opt/security-dbs/rustsec-advisory-db \
    && TRIVY_CACHE_DIR=/opt/security-dbs/trivy trivy image --download-db-only \
    && freshclam --datadir=/opt/security-dbs/clamav --user=root \
    && git clone --depth 1 https://github.com/opengrep/opengrep-rules.git /opt/security-dbs/opengrep-rules \
    && rm -rf /opt/security-dbs/opengrep-rules/.git \
    && git clone --depth 1 https://github.com/rustsec/advisory-db.git /opt/security-dbs/rustsec-advisory-db \
    && rm -rf /opt/security-dbs/rustsec-advisory-db/.git \
    && date -u +"%Y-%m-%dT%H:%M:%SZ" > /opt/security-dbs/UPDATED_AT \
    && chown -R runner:runner /opt/security-dbs \
    && chmod -R a+rX /opt/security-dbs

COPY container-entrypoint.sh /usr/local/bin/container-entrypoint.sh
RUN chmod 0755 /usr/local/bin/container-entrypoint.sh

USER runner
ENV LANG=en_US.UTF-8 LANGUAGE=en_US:en LC_ALL=en_US.UTF-8 \
    PATH=/home/runner/.local/bin:/home/runner/go/bin:/usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    RUNNER_DIR=/opt/actions-runner \
    TRIVY_CACHE_DIR=/opt/security-dbs/trivy \
    CLAMAV_DB_DIR=/opt/security-dbs/clamav \
    OPENGREP_RULES_DIR=/opt/security-dbs/opengrep-rules \
    RUSTSEC_DB_DIR=/opt/security-dbs/rustsec-advisory-db
WORKDIR /opt/actions-runner
ENTRYPOINT ["/usr/local/bin/container-entrypoint.sh"]
