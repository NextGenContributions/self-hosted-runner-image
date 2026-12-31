# Changelog

## [1.2.0] - 2026-12-31

### Changed

- Merge pull request #14 from NextGenContributions/feat/betterleaks-swap
- feat: replace gitleaks with betterleaks v2.0.3


## [1.1.0] - 2026-12-28

### Changed

- Merge pull request #2 from NextGenContributions/fix/workflow-tag-publishing
- fix(ci): don't publish an image for the v1 workflow alias tag


## [1.0.3] - 2026-12-27

### Changed

- Security refresh; no commits since the previous release.


## [1.0.2] - 2026-12-25

### Changed

- fix: amd64 loader libs step only on arm64 targets (skip native amd64)
- fix: pin ports sources to arm64 so amd64 arch update succeeds


## [1.0.1] - 2026-12-25

### Changed

- feat: amd64 runtime libs for x86_64 Android SDK/NDK prebuilts under qemu binfmt
- fix: verify docker client tarball sha256 per arch


## [1.0.0] - 2026-12-25

### Changed

- Initial release: Ubuntu 24.04 multi-arch runner image (amd64 + arm64) approximating the GitHub-hosted ubuntu-24.04 toolset, actions/runner 2.339.1 baked in.
