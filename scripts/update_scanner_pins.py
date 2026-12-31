#!/usr/bin/env python3
"""Bump pinned security-scanner versions + SHA256s in ../Dockerfile.

Queries GitHub latest releases (and PyPI/npm/golang proxy for the
language-pack tools), downloads each linux amd64+arm64 asset, computes its
SHA256, and rewrites the matching `ARG <TOOL>_VERSION=` /
`ARG <TOOL>_SHA256_<ARCH>=` lines. Tools whose upstream publishes a
checksums file are still hashed from the downloaded bytes here, so the
values written are verified against the actual artifacts.

cargo-audit ships no prebuilt binaries; only its version ARG is bumped
(it is built from crates.io in the Dockerfile builder stage).
"""
import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCKERFILE = ROOT / "Dockerfile"

UA = {"User-Agent": "update-scanners", "Accept": "application/vnd.github+json"}


def fetch_json(url):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def latest_tag(repo):
    d = fetch_json(f"https://api.github.com/repos/{repo}/releases/latest")
    return d["tag_name"].removeprefix("v")


def sha256_url(url):
    h = hashlib.sha256()
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=600) as r:
        while chunk := r.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def gh_asset(repo, version, pattern):
    url = (f"https://github.com/{repo}/releases/download/"
           f"v{version}/{pattern}")
    return url


# tool -> (repo, {arch: asset name with {v} placeholder})
GH_TOOLS = {
    "OPENGREP": ("opengrep/opengrep", {
        "AMD64": "opengrep_linux_x86", "ARM64": "opengrep_linux_aarch64"}),
    "TRIVY": ("aquasecurity/trivy", {
        "AMD64": "trivy_{v}_Linux-64bit.tar.gz",
        "ARM64": "trivy_{v}_Linux-ARM64.tar.gz"}),
    "OSV_SCANNER": ("google/osv-scanner", {
        "AMD64": "osv-scanner_linux_amd64", "ARM64": "osv-scanner_linux_arm64"}),
    "BETTERLEAKS": ("betterleaks/betterleaks", {
        "AMD64": "betterleaks_{v}_linux_x64.tar.gz",
        "ARM64": "betterleaks_{v}_linux_arm64.tar.gz"}),
    "ZIZMOR": ("zizmorcore/zizmor", {
        "AMD64": "zizmor-x86_64-unknown-linux-gnu.tar.gz",
        "ARM64": "zizmor-aarch64-unknown-linux-gnu.tar.gz"}),
    "CARGO_DENY": ("EmbarkStudios/cargo-deny", {
        "AMD64": "cargo-deny_{v}_x86_64-unknown-linux-musl.tar.gz",
        "ARM64": "cargo-deny_{v}_aarch64-unknown-linux-musl.tar.gz"}),
    "GOSEC": ("securego/gosec", {
        "AMD64": "gosec_{v}_linux_amd64.tar.gz",
        "ARM64": "gosec_{v}_linux_arm64.tar.gz"}),
}
# cargo-deny tags have no leading v: handled by stripping in latest_tag and
# re-adding per-tool below.
V_PREFIX = {"CARGO_DENY": ""}


def set_arg(text, name, value):
    pat = re.compile(rf"^ARG {name}=.*$", re.M)
    if not pat.search(text):
        raise SystemExit(f"ARG {name} not found in Dockerfile")
    return pat.sub(f"ARG {name}={value}", text)


def main():
    text = DOCKERFILE.read_text()
    changed = []

    for tool, (repo, assets) in GH_TOOLS.items():
        version = latest_tag(repo)
        prefix = V_PREFIX.get(tool, "v")
        updates = {f"{tool}_VERSION": version}
        for arch, pattern in assets.items():
            asset = pattern.format(v=version)
            url = f"https://github.com/{repo}/releases/download/{prefix}{version}/{asset}"
            print(f"{tool} {arch}: {asset}", flush=True)
            updates[f"{tool}_SHA256_{arch}"] = sha256_url(url)
        for name, value in updates.items():
            new = set_arg(text, name, value)
            if new != text:
                changed.append(name)
                text = new

    # Language-pack tools: version-only pins (installed via pip/go/npm).
    lang = {
        "BANDIT_VERSION": fetch_json("https://pypi.org/pypi/bandit/json")["info"]["version"],
        "RUFF_VERSION": fetch_json("https://pypi.org/pypi/ruff/json")["info"]["version"],
        "LOCKFILE_LINT_VERSION": fetch_json(
            "https://registry.npmjs.org/lockfile-lint/latest")["version"],
        "GOVULNCHECK_VERSION": fetch_json(
            "https://proxy.golang.org/golang.org/x/vuln/@latest")["Version"].removeprefix("v"),
        "CARGO_AUDIT_VERSION": None,  # filled below (crates.io needs UA header)
    }
    req = urllib.request.Request(
        "https://crates.io/api/v1/crates/cargo-audit", headers=UA)
    with urllib.request.urlopen(req, timeout=60) as r:
        lang["CARGO_AUDIT_VERSION"] = json.load(r)["crate"]["max_stable_version"]
    for name, value in lang.items():
        new = set_arg(text, name, value)
        if new != text:
            changed.append(name)
            text = new

    if changed:
        DOCKERFILE.write_text(text)
        print("updated:", ", ".join(changed))
    else:
        print("all scanner pins already current")
    return 0


if __name__ == "__main__":
    sys.exit(main())
