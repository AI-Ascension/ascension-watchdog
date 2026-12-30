<!-- showcase:banner:start -->
<p align="center">
  <img src="docs/images/banner.png" alt="ascension-watchdog by AI Ascension" width="100%">
</p>
<!-- showcase:banner:end -->

<!-- showcase:nav:start -->
**AI Ascension** · [All repositories](https://github.com/AI-Ascension) · [Docs](docs/) · [Contributing](https://github.com/AI-Ascension/.github/blob/main/CONTRIBUTING.md) · [Security](SECURITY.md)
<!-- showcase:nav:end -->

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/AI-Ascension/.github/main/profile/assets/banner-dark.svg">
  <img alt="AI-Ascension — Inspect how AI requests to a game get fenced, one Rust contract at a time. Bounded runtime host trace confirmed. Deterministic tests: confirmed." src="https://raw.githubusercontent.com/AI-Ascension/.github/main/profile/assets/banner-light.svg" width="100%">
</picture>

# Ascension Watchdog

## About

Deterministic Rust deployment supervision and crash recovery for AI-Ascension.

This repository is the watchdog's Rust workspace. It contains the `watchdog` binary and its operational CLI, the Linux and Windows service wrappers, and the integration tests. It owns deployment supervision, owner-local storage, restricted process adapters, and operational commands. It does not own gameplay, game leases, provider execution, or experiment semantics.

This is a bounded [Ascension](https://github.com/AI-Ascension/sts2-harness) operations component. **The Climb — by AI Ascension** does not imply that a watchdog service, 24/7 operation, or recovery guarantee has been verified.

The OS service manager owns the watchdog. The watchdog supervises gateway and harness executables. The gateway owns game lifecycle authority and uses a restricted host broker. The harness owns MCP and provider processes. Uncertain game operations remain subject to owner-side reconciliation. They are never retried blindly.

## Install

The toolchain is pinned in `rust-toolchain.toml` (Rust 1.97.1). The crates require Rust 1.97 or later and use edition 2024. Build the binary from a clone:

```sh
cargo build --release --locked
```

The binary is written to `target/release/watchdog`.

### Linux service

On Linux, `deploy/linux/install.sh` prepares the service for one release that is already validated. The release must already be under `/opt/ascension-watchdog/releases`. The script must run as root:

```sh
sudo deploy/linux/install.sh /opt/ascension-watchdog/releases/RELEASE_ID
```

The script creates the `ascension-watchdog` system user and its state directory, links `/opt/ascension-watchdog/current` to the release, installs `ascension-watchdog.service` in systemd, and enables it. The unit runs `watchdog daemon --config /etc/ascension-watchdog/watchdog.json` from the `current` link. The script does not start the service. To switch to another release, use the watchdog release activation command, not the installer.

`deploy/linux/uninstall.sh` stops the service if it is running, disables it, and removes the unit file. State and releases stay in place.

### Windows service

On Windows, `deploy/windows/install.ps1` takes `-ReleasePath`, `-ConfigPath`, `-VerifierPath`, and `-VerifierSha256` (64 hex digits):

```powershell
.\deploy\windows\install.ps1 -ReleasePath C:\path\to\release -ConfigPath C:\path\to\watchdog.json -VerifierPath C:\path\to\verifier.exe -VerifierSha256 <64 hex digits>
```

The verifier must be independently protected from the release stage. It must not be the candidate `watchdog.exe` being installed. The optional `-ServiceAccount` parameter accepts only the default, `NT SERVICE\ascension-watchdog`.

`deploy/windows/uninstall.ps1` takes `-ExecutablePath`, `-ExecutableSha256`, and `-ConfigPath`.

## Quick Start

```sh
cargo build --release --locked
./target/release/watchdog help
./target/release/watchdog preflight --state-directory /existing/local/state --reserve-bytes 1073741824 --staging-bytes 0 --backup-bytes 0
```

Replace the preflight path with an existing local directory. Supply the actual staging and backup requirements. The preflight command is also available through Cargo without installing the binary: `cargo run --locked --bin watchdog -- preflight --state-directory /existing/local/state --reserve-bytes 1073741824 --staging-bytes 0 --backup-bytes 0`.

## Usage

Most commands take `--config PATH`. When the flag is missing, the default is `config/watchdog.json`. The `service` commands run only on Windows. On Linux they return an error, and `deploy/linux/install.sh` does the service setup instead.

```text
ascension-watchdog

Usage:
  watchdog config validate [PATH]
  watchdog config sample [PATH]
  watchdog preflight --state-directory PATH [--reserve-bytes N] [--staging-bytes N] [--backup-bytes N]
  watchdog qualification verify-native --evidence PATH --receipt PATH --expected-source-revision SHA
  watchdog qualification write-synthetic --source-revision SHA --os OS --receipt-sha256 SHA256 --output PATH
  watchdog release inspect --config PATH --release-id ID
  watchdog release inspect --manifest PATH --root PATH
  watchdog release source-set verify --manifest PATH --repo NAME=PATH [...] [--artifact NAME=PATH [...]]
  watchdog release build-set --manifest PATH --plan PATH --repo NAME=PATH [...] [--artifact NAME=PATH [...]] [--scratch PATH]
  watchdog release stage-set --manifest PATH --catalog PATH --release-id ID --config PATH --compatibility PATH --role NAME=PATH [...] --repo NAME=PATH [...]
  watchdog release activate --config PATH --release-id ID --expected-release-digest DIGEST --idempotency-key KEY
  watchdog release rollback --config PATH --release-id ID --expected-release-digest DIGEST --idempotency-key KEY
  watchdog restore --config PATH --backup PATH [--database PATH] --rekey
  watchdog init --config PATH [--database PATH]
  watchdog migrate gateway-health --config PATH
  watchdog diagnostics --config PATH
  watchdog components --config PATH
  watchdog doctor|status|start|pause|resume|drain|stop --config PATH
  watchdog quarantine --config PATH --idempotency-key KEY --attempt-id ID --reason REASON
  watchdog retry --config PATH --idempotency-key KEY --attempt-id ID [--policy requeue|reconstruction]
  watchdog reconcile --config PATH --idempotency-key KEY --target deployment|component|job|attempt [--id ID]
  watchdog backup --config PATH --idempotency-key KEY --backup-id ID
  watchdog daemon --config PATH [--once]
  watchdog service install --config PATH [--executable PATH] [--account NAME]
  watchdog service uninstall --config PATH
  watchdog job submit --config PATH --idempotency-key KEY --kind KIND [--payload JSON|--payload-file PATH]
  watchdog job list|claim|complete|fail --config PATH ...

Read-only status and doctor never initialize missing state.
```

### Disk preflight

`watchdog preflight` is read-only. It rejects indirect paths and returns a nonzero exit on insufficient headroom. Its default runtime reserve is 1 GiB. A passing probe does not reserve space, authorize host testing, verify filesystem durability, or install or start a service. Recheck immediately before bounded staging or backup operations. No files are reclaimed automatically.

### Release inspection

`watchdog release inspect --manifest PATH --root PATH` checks a release document and the exact artifact bytes without activating them. The manifest digest it reports covers the original input bytes, including whitespace. It returns nonzero on tampering or malformed input. Inspection alone grants no launch authority.

### Source-set verification

`watchdog release source-set verify --manifest PATH --repo NAME=PATH [...]` checks a candidate source manifest against explicitly supplied clean Git worktrees. It verifies full commit pins, GitHub remotes, the four `coop-native-v1` contract artifact locations, their `SHA256SUMS` entries, and the current consumer-conformance bindings.

For an artifact-only delivery commit, the manifest can also pin its underlying `source_revision` and `source_tree`. The verifier requires ancestry. It rejects changes outside that repository's declared artifact directory.

A failed admission prints the complete JSON report to stdout and exits nonzero. The command never fetches, builds, installs, activates, or runs a companion. The recorded resume-wave result is in [`docs/evidence/source-set-gate-20260911.md`](docs/evidence/source-set-gate-20260911.md).

### Offline restore

Offline backup rekey is explicit and stopped by construction:

```sh
watchdog restore --config PATH --backup PATH [--database PATH] --rekey
```

The command verifies the owner-local snapshot and requires a fresh deployment identity. It increments the durable generation and quarantines inherited work. It reports `blocked_until_fenced=true`. It never swaps a running daemon's store, restores old leases, launches a process, or activates a release.

## Configuration

The watchdog reads its config from `--config PATH`, or from `config/watchdog.json` when the flag is missing. The repository ships `config/watchdog.example.json` as a sample. The sample starts with `desired_mode` set to `stopped`, no components, and `allow_synthetic_children` set to `false`.

- `watchdog config validate [PATH]` checks a config file and prints its digest.
- `watchdog config sample [PATH]` writes the default config to a path.
- `watchdog init --config PATH [--database PATH]` initializes the state database. `--database` overrides the `database` path in the config file.

On Linux, the installed unit reads `/etc/ascension-watchdog/watchdog.json`.

## Development

Run the test and lint gates with the pinned toolchain:

```sh
cargo test --workspace --all-targets --all-features --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
```

The CI workflow in `.github/workflows/ci.yml` also runs `cargo fmt --all --check`, the soak-script tests in `deploy/soak/`, a release build, and `cargo deny` for advisories, licenses, bans, and sources.

Read `docs/architecture.md` before changing boundaries. Contributor rules are in `AGENTS.md`.

## Notes

### Status

Watchdog PRs [#11](https://github.com/AI-Ascension/ascension-watchdog/pull/11) and [#6](https://github.com/AI-Ascension/ascension-watchdog/pull/6) are merged into `bootstrap`. The watchdog's product and hosted quality gates pass. The synchronized protocol, gateway, MCP, and harness refreshes are merged in companion PRs [#43](https://github.com/AI-Ascension/sts2-protocol/pull/43), [#45](https://github.com/AI-Ascension/sts2-gateway/pull/45), [#46](https://github.com/AI-Ascension/sts2-mcp-server/pull/46), and [#90](https://github.com/AI-Ascension/sts2-harness/pull/90). Current-main source-set admission and the pinned unified build and component-conformance gate pass.

The candidate remains unactivated. No native service, live-host recovery, host reboot, refreshed-release rollback, or completed soak validation is claimed.

Evidence for the current main is in the [current-main refresh evidence](docs/evidence/current-main-refresh-source-set-20260912.md), the [current-main machine-readable result](docs/evidence/current-main-refresh-source-set-20260912.json), the [unified build evidence](docs/evidence/current-main-refresh-build-set-20260912.md), and the [requirement reconciliation](docs/evidence/requirement-evidence-20260912.json). For historical checkpoints and independent verification boundaries, see the [post-merge refresh evidence](docs/evidence/postmerge-refresh-source-set-20260911.md) and the [machine-readable release checkpoint](docs/evidence/release-set-verification-20260911.json).

The current resume wave exposes the authenticated `quarantine` operation and a bounded, read-only `diagnostics` command. Both are source-tested and merged via PR [#11](https://github.com/AI-Ascension/ascension-watchdog/pull/11). Persistent OpenTelemetry exporter queues are now present on observability main through merged PR [#20](https://github.com/AI-Ascension/ai-agent-observability/pull/20). The portability fix for minimal static-probe environments is merged in PR [#22](https://github.com/AI-Ascension/ai-agent-observability/pull/22). Container rendering, image build, and live queue recovery remain unverified in this environment.

The moving companion heads captured for the next integration review are listed in [`workspace-manifest.candidate.json`](workspace-manifest.candidate.json), with the dated current record in [`docs/evidence/current-source-set-20260911.md`](docs/evidence/current-source-set-20260911.md). The candidate manifest must not be treated as an installed release.

The merged artifact-refresh branches have a separate historical candidate manifest, [`workspace-manifest.coop-refresh.candidate.json`](workspace-manifest.coop-refresh.candidate.json). The current-main post-merge gate, the local regenerated candidate, and the merged current-main result are recorded separately in [`workspace-manifest.postmerge-20260911.json`](workspace-manifest.postmerge-20260911.json), [`workspace-manifest.postmerge-refresh-20260911.json`](workspace-manifest.postmerge-refresh-20260911.json), [`workspace-manifest.current-main-refresh-20260911.json`](workspace-manifest.current-main-refresh-20260911.json), [`docs/evidence/postmerge-refresh-source-set-20260911.md`](docs/evidence/postmerge-refresh-source-set-20260911.md), [`docs/evidence/postmerge-refresh-source-set-20260911.json`](docs/evidence/postmerge-refresh-source-set-20260911.json), and [`docs/evidence/current-main-refresh-source-set-20260911.json`](docs/evidence/current-main-refresh-source-set-20260911.json). Current-main source-set admission passes. All runtime gates remain separate and unactivated.

### Native smoke test

An explicitly gated native Linux process-boundary smoke is recorded in [`docs/evidence/real-harness-worker.md`](docs/evidence/real-harness-worker.md). The test is ignored by default and runs only when `ASCENSION_WATCHDOG_REAL_HARNESS_SMOKE=1` is set.

It launched the merged harness PR #66 hardening image `58dede2` from the watchdog process manager. It authenticated the worker endpoint, admitted one bounded dispatch, and persisted stop and cleanup (`1 passed`, 25.33s; image SHA-256 `5286706d03c27c00e32493c1adf8864e972f7a53d1f863c046aed32d56a1644f`). Its gateway and MCP children were synthetic HTTP-503 and `/usr/bin/true` faults. The run therefore does not establish gameplay, provider, service, reboot, release, or soak evidence.

### Limits

Core tests include synthetic subprocess restart and persisted stop. They do not cover native service recovery. Administrative IPC, platform containment, and exact companion integration remain separate delivery gates.

The watchdog now source-tests a durable protected release selector and authenticated activation and rollback. That is not evidence of a sealed cross-repository or native release handoff.

## License

This project is licensed under the MIT License; see [LICENSE](LICENSE). This project does not distribute game files or grant rights to them. Third-party notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

<!-- showcase:credit:start -->
<!-- generated-by: github-showcase-skill v=1.0.0 std=ct-std-v1 -->
<p align="center"><sub>README styled with <a href="https://github.com/CompleteTech-Skills/github-showcase-skill">github-showcase-skill</a> by CompleteTech LLC · <a href="https://github.com/CompleteTech-Skills/github-showcase-skill#quick-start">Get the skill</a></sub></p>
<!-- showcase:credit:end -->

<!-- showcase:footer:start -->
<p align="center">
  <a href="https://www.complete.tech">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/CompleteTech-Skills/github-showcase-skill/main/assets/brand/logo-dark.png">
      <img src="https://raw.githubusercontent.com/CompleteTech-Skills/github-showcase-skill/main/assets/brand/logo.png" alt="CompleteTech LLC" width="200">
    </picture>
  </a>
  <br>
  Built by <a href="https://www.complete.tech">CompleteTech LLC</a> · Innovation at Every Integration
</p>
<!-- showcase:footer:end -->
