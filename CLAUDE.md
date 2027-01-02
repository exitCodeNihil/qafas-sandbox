# Qafas Sandbox — project brief

Fast, secure execution sandbox for LLM coding agents. One Rust daemon (`qafas`) with three isolation tiers: `native` (OS process sandbox, like Claude Code and Codex), `vm` (containers: the podman machine on macOS, Docker Engine or podman on Linux, or pods on Kubernetes with the chart in `deploy/helm/qafas`), `remote` (Firecracker microVMs on Linux/KVM). A browser inside the sandbox, in-sandbox telemetry and escape detection, a Go control plane with sessions/traces/alerts, a React dashboard, a TypeScript SDK, and a `pi` harness extension as the reference client.

**Target deployment:** air-gapped / on-prem environments at a fixed, declared scale — small to medium fleets first (one control plane + SQLite, a handful to a few dozen worker hosts). It can grow past that, but elastic, hyperscale or hosted-SaaS use is not the initial target. Design consequences: no cloud dependency or phone-home, every artifact can be carried in offline, capacity is a calculation (sizes × declared host caps, no overcommit by default), not autoscaling.

This is a standalone repository and product. Do not read or import from `../llm-router`.

## Read first
1. `README.md` — what it is, and the one-machine quick start (packages, Docker, macOS from source).
2. `docs/protocol.md` — the contract (v1–v5.5). Change it only via the lead, in one commit with `crates/proto`, `sdk/ts/src/types.ts`, `controlplane/internal/events/types.go` (and `web/src/lib/types.ts`), plus the SDKs that read the changed fields (`sdk/python`, `sdk/go`, `sdk/java`; `sdk/rust` uses `crates/proto` itself).
3. `docs/decisions.md` — D1–D37, decisions already made; do not re-open them.
4. `docs/security.md` — controls in place vs deferred (M1–M64); `SECURITY.md` — how to report.
5. `docs/deployment.md` — production: roles, ports, permissions, install methods, TLS, Firecracker workers, operations. `docs/airgap.md` — the offline install.

## Working model
- **Lead (Fable) plans, reviews and validates every gate.** Implementation is delegated to Opus (daemon), Sonnet (control plane, SDK, bench, dashboard) and Haiku (build, deploy, docs). Nobody starts before the contract is committed.
- Implementation agents report; the lead runs the gate commands personally and records what was observed in the commit or the PR.
- Ponytail rules: minimum code that works, reuse before write, no speculative abstractions, one runnable check per non-trivial module, `ponytail:` comment on every deliberate shortcut naming the ceiling and the upgrade path.

## Stack (decided)
Rust 1.89 workspace (`crates/proto`, `crates/agent-core`, `crates/guest-agent`, `crates/qafas`; static musl for both `aarch64` and `x86_64`), Go 1.26 stdlib control plane with SQLite (`modernc.org/sqlite`), React 19 + Vite + StyleX + `@astryxdesign` UI, SDKs in `sdk/<lang>` with one API across languages — TypeScript (`sdk/ts`, also the `sbx` CLI), Python, Go, Rust (on `crates/proto`) and Java — and the pi extension (loaded by pi's jiti, no build). Ports: guest-agent 7777, qafas 7700, control plane 7800, sandbox previews 7801, UI dev 5173, egress proxy 3128, Kubernetes NetworkPolicy canary 3127.

## Hard rules
- LLM API keys never enter a sandbox. pi runs on the host.
- `user_bash` handler in the pi extension must never throw (pi falls back to host execution). Return a failed result instead.
- Egress is deny-by-default and enforced outside the sandbox; the sandbox has no DNS resolver of its own (on Docker, the embedded resolver answers only sandbox-network names: D32).
- The workspace is mounted or extracted at the identical absolute path inside the sandbox. No path translation layer.
- Chromium is never launched with `--single-process`.
- Every qafas event carries `pi_session` and `tool_call_id` from the request headers.
- `trust: untrusted` never resolves to the `native` tier. Only the harness (never the model) can widen egress.
- Detection signals from the boundary (proxy, sandbox denials, seccomp kills) are authoritative; in-sandbox telemetry is enrichment.

## Dev machine (macOS)
`make tools` installs the Rust cross targets and zig; `make machine` sizes the podman machine (6 vCPU / 8 GB) for browser work. The `pi` harness extension follows pi's `examples/extensions/gondolin/index.ts` pattern.

## Commands
`make tools` · `make machine` · `make guest-agent` · `make image` · `make qafas` · `make cp` · `make web` · `make sdk` · `make dev-local` · `make test` · `make demo` · `make bench` · `make doctor` · `make chart` (lint and render the Helm chart) · `scripts/package.sh <version>` (deb/rpm via nfpm, plus what `deploy/docker/Dockerfile.*` COPY)

## Releasing
[Release Please](https://github.com/googleapis/release-please), as in llm-router. Title every PR as a conventional commit and squash- or rebase-merge it: `fix:` is a patch, `feat:` a minor, `feat!:`/`BREAKING CHANGE` also a minor before 1.0; `chore:`, `docs:`, `ci:`, `test:` don't release. `release.yml` keeps one release PR open on main ("chore(main): release X.Y.Z") that collects them into `CHANGELOG.md` and the version everywhere it is written (`release-please-config.json` `extra-files`: `VERSION`, Cargo.toml/lock, the SDKs, the three protocol mirrors, `deploy/helm/qafas/Chart.yaml`, `deploy/docker/.env.example`, the install docs' `V=` lines). Merging it tags vX.Y.Z and opens the GitHub release as a draft; the same run builds and attaches the deb/rpm packages, the linux and darwin tarballs, the CLI tgz, the Java SDK jar and pom, the Helm chart (`qafas-chart-<v>.tgz`, also pushed to `oci://ghcr.io/<owner>/charts/qafas`), `sbx-base-<v>-<arch>.tar.zst`, `qafas-firecracker-<v>-<arch>.tar.zst`, `images.txt` with `qafas-save-images.sh`/`qafas-load-images.sh`, pushes `ghcr.io/<owner>/qafas-sandbox/{sbx-base,controlplane,qafas,sbx}`, and `finalize` writes `SHA256SUMS`, publishes, and tags `sdk/go/vX.Y.Z` for the Go module (Rust installs as a git dependency on `vX.Y.Z`). Don't edit `VERSION` or `CHANGELOG.md`, and don't tag by hand. Release Please runs as the release GitHub App (repo variable `RELEASE_APP_CLIENT_ID`, secret `RELEASE_APP_PRIVATE_KEY`; the App has Contents, Pull requests and Issues read/write and is installed on this repo only), so the release PR gets its own `ci` and `e2e` runs and merges like any PR, never with `--admin`. Without the App, `release.yml` falls back to the workflow token and the release PR's runs wait as `action_required`: approve them with `gh api -X POST repos/<owner>/<repo>/actions/runs/<id>/approve` (ids from `gh run list --branch release-please--branches--main --event pull_request`). The guest image and the daemon must be the same version (the egress proxy runs the image's `qafas`). The `sdks` job publishes the SDKs: npm, PyPI, crates.io (`qafas-proto`, then `qafas-sandbox`) and Maven Central, each switched by a repo variable (`PUBLISH_NPM`, `PUBLISH_PYPI`, `PUBLISH_CRATES`, `PUBLISH_MAVEN`; trusted publishing, plus `CENTRAL_*`/`MAVEN_GPG_*` secrets for Maven) — never switch one on without the user; `gh workflow run release.yml -f tag=vX.Y.Z -f sdks_only=true` republishes a release's SDKs alone. Re-run a release's build: `gh workflow run release.yml -f tag=vX.Y.Z`. Branch protection: `scripts/protect-main.sh` once the repo is public.
