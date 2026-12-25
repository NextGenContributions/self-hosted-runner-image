# Self-hosted GitHub Actions runner image: Ubuntu 24.04 (amd64 + arm64) approximating
# the GitHub-hosted ubuntu-24.04 toolset. NOT a clone of GitHub's image
# (theirs is a full VM image with many SDKs); this covers the common dev
# toolchain so ordinary checkout/script/language jobs run unmodified.
# Designed to run one fresh container per job; the image layers are never
# written by a job. Published to GHCR by .github/workflows (see README).
ARG UBUNTU_VERSION=24.04
ARG RUNNER_VERSION=2.339.1
FROM ubuntu:${UBUNTU_VERSION}@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
# Downstream hosts may exempt this image from weekly prune via this label.
LABEL org.oracle-vm.keep="true"

ARG RUNNER_VERSION
ARG DEBIAN_FRONTEND=noninteractive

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
      build-essential pkg-config cmake ninja-build \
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

# Job user. No sudoers entry: jobs run under no-new-privileges with all caps
# dropped, so sudo could not elevate anyway — see docs/self-hosted-runner.md.
RUN groupadd -g 1001 runner \
    && useradd -m -u 1001 -g runner -s /bin/bash runner \
    && chown -R runner:runner /opt/actions-runner

COPY container-entrypoint.sh /usr/local/bin/container-entrypoint.sh
RUN chmod 0755 /usr/local/bin/container-entrypoint.sh

USER runner
ENV LANG=en_US.UTF-8 LANGUAGE=en_US:en LC_ALL=en_US.UTF-8 \
    PATH=/home/runner/.local/bin:/home/runner/go/bin:/usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    RUNNER_DIR=/opt/actions-runner
WORKDIR /opt/actions-runner
ENTRYPOINT ["/usr/local/bin/container-entrypoint.sh"]
