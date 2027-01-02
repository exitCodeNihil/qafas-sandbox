# Decisions (ADR log)

This is the log of decisions already made, D1 to D37, in the order they were made. Other docs and code cite them by ID (for example "D25"), so IDs never change and are never reused.

Each entry gives the decision (in the heading), why it was made, and, where the entry says so, what would change it or what was deliberately not done. Decisions are not re-opened. A later entry can amend an earlier one and says so: D27 amends D25, D32 records a deviation from D7, and D36 amends D2.

## Index

| ID | Decision |
|---|---|
| [D1](#d1--warm-pool--snapshot-machinery-not-fast-boot) | Warm pool and snapshot machinery, not fast boot |
| [D2](#d2--rust-for-guest-agent-and-qafas-go-for-the-control-plane-react-for-ui) | Rust for guest-agent and qafas, Go for the control plane, React for UI |
| [D3](#d3--local-backend-is-one-warm-linux-vm-with-containers-inside-not-a-vm-per-task) | Local backend is one warm Linux VM with containers inside |
| [D4](#d4--identical-absolute-path-inside-the-sandbox) | Identical absolute path inside the sandbox |
| [D5](#d5--sqlite-moderncorgsqlite-now-tursolibsql-later-if-needed) | SQLite now; Turso/libSQL later if needed |
| [D6](#d6--secrets-never-enter-the-sandbox-credential-injection-is-phase-2) | Secrets never enter the sandbox |
| [D7](#d7--egress-enforced-outside-the-sandbox-deny-by-default-no-dns-inside) | Egress enforced outside, deny by default, no DNS inside |
| [D8](#d8--seccomp-deny-list-in-guest-agent-chromium-exempt) | seccomp deny-list in guest-agent, Chromium exempt |
| [D9](#d9--pi-on-the-host-tools-proxied-into-the-sandbox-design-b) | pi on the host, tools proxied into the sandbox |
| [D10](#d10--user_bash-fails-closed) | `user_bash` fails closed |
| [D11](#d11--grep-is-re-implemented-not-delegated) | grep is re-implemented, not delegated |
| [D12](#d12--browser-inside-the-sandbox-one-process-per-sandbox-one-context-per-session) | Browser inside the sandbox |
| [D13](#d13--_snapshotforai-for-accessibility-snapshots) | `_snapshotForAI()` for accessibility snapshots |
| [D14](#d14--build-both-musl-targets-from-day-one-x86_64-tested-for-real-only-on-the-remote-box) | Build both musl targets from day one |
| [D15](#d15--repository-scope) | Repository scope |
| [D16](#d16--three-tiers-native-first-2026-09-08) | Three tiers, native first |
| [D17](#d17--one-agent-core-crate-serves-both-the-guest-and-the-native-tier) | One agent-core crate serves the guest and the native tier |
| [D18](#d18--detection-is-layered-boundary-first) | Detection is layered, boundary-first |
| [D19](#d19--ebpf-via-bpftrace-not-a-custom-program) | eBPF via bpftrace, not a custom program |
| [D20](#d20--traces-are-opentelemetry-shaped-storage-stays-ours) | Traces are OpenTelemetry-shaped, storage stays ours |
| [D21](#d21--tools-are-requested-probed-and-reported-never-silently-installed) | Tools are requested, probed and reported, never silently installed |
| [D22](#d22--the-harness-not-the-model-extends-egress) | The harness, not the model, extends egress |
| [D23](#d23--idle-sandboxes-sleep-and-wake-on-use-v4) | Idle sandboxes sleep, and wake on use (v4) |
| [D24](#d24--monitoring-hand-rolled-prometheus-text-the-control-plane-is-the-only-scrape-target-langfuse-via-otlp) | Monitoring: hand-rolled Prometheus text, one scrape target, Langfuse via OTLP |
| [D25](#d25--one-pooled-runtime-per-host-firecracker-first-one-vocabulary) | One pooled runtime per host, Firecracker first, one vocabulary |
| [D26](#d26--hosts-templates-sandboxes-the-operator-workflow-v4c) | Hosts, templates, sandboxes: the operator workflow (v4c) |
| [D27](#d27--sizes-named-or-custom-enforced-at-the-boundary-placement-is-tier--fit-v5) | Sizes: named or custom, enforced at the boundary, placement is tier + fit (v5) |
| [D28](#d28--the-debt-pay-down-2026-09-18-the-daemons-record-is-the-record-usage-is-pushed) | The debt pay-down (2026-09-18) |
| [D29](#d29--installable-on-a-linux-server-2026-09-20-packages-images-and-what-rootful-podman-needed) | Installable on a Linux server (2026-09-20) |
| [D30](#d30--template-security-grades-a-linpeas-style-checklist-not-linpeas-2026-09-24) | Template security grades (2026-09-24) |
| [D31](#d31--internal-mirrors-are-an-operators-private-range-allowlist-not-a-policy-override-2026-10-06) | Internal mirrors are an operator's private-range allowlist (2026-10-06) |
| [D32](#d32--the-vm-tier-also-runs-on-docker-engine-as-a-dialect-of-the-podman-backend-2026-10-06) | The vm tier also runs on Docker Engine (2026-10-06) |
| [D33](#d33--on-podman-no_new_privs-is-set-per-process-not-on-the-container-2026-10-09) | On podman, no_new_privs is set per process (2026-10-09) |
| [D34](#d34--credentials-are-attached-at-the-egress-proxy-for-bound-hosts-only-2026-10-20) | Credentials are attached at the egress proxy, for bound hosts only (2026-10-20) |
| [D35](#d35--on-kubernetes-a-sandbox-is-a-pod-served-as-the-vm-tier-by-our-own-engine-2026-12-30) | On Kubernetes a sandbox is a pod, served as the `vm` tier by our own engine (2026-12-30) |
| [D36](#d36--clusters-join-with-a-one-time-token-and-connect-outwards-the-control-plane-relays-2026-12-30) | Clusters join with a one-time token and connect outwards; the control plane relays (2026-12-30) |
| [D37](#d37--sandbox-previews-are-served-on-their-own-origin-2026-12-30) | Sandbox previews are served on their own origin (2026-12-30) |

## D1 — Warm pool + snapshot machinery, not fast boot
Nothing cold-boots a Linux userland in tens of ms; Firecracker's ~125 ms is the floor and every sub-100 ms vendor serves from a pool (RESEARCH §0, §2). The POC allocates from a warm pool and boots only to refill it. Snapshot restore with working-set prefetch is phase 2.

Revisit if pool memory cost per developer machine becomes the binding constraint.


## D2 — Rust for guest-agent and qafas, Go for the control plane, React for UI
User decision. Rust gives one static musl binary that is both PID 1 in Firecracker and a container entrypoint, plus direct control of vsock, PTY, seccomp. Go keeps the control plane in the language of the user's other services and the Firecracker/E2B/Hypeman ecosystem. The data path never crosses the language boundary.


## D3 — Local backend is one warm Linux VM with containers inside, not a VM per task
Measured on the M5: exec into a running container inside the podman machine is ~107 ms via the CLI, of which ~63 ms is CLI + transport. Apple `container` boots a VM per container in 0.7–0.9 s. VZ save/restore is gated behind a private Apple entitlement, so no fast restore exists on macOS. The POC reuses the existing `podman-machine-default` (applehv) and its REST socket.

Revisit if nested virtualization on M3+ is measured cheap enough for per-task microVMs.


## D4 — Identical absolute path inside the sandbox
gemini-cli's trick. Deletes the path-translation layer that Gondolin needs. Podman: the machine already shares `/Users`, `/private`, `/var/folders` over virtiofs at the same paths. Firecracker: tar extracted at the same path. Builds on the virtiofs mount are slow (8–27× vs VM disk); accepted for the POC, phase 2 moves the workspace to VM-native disk with sync.


## D5 — SQLite (modernc.org/sqlite) now; Turso/libSQL later if needed
Checked 2026-09-08: Turso DB (`tursodatabase/turso`), libSQL and `go-libsql` are all MIT. `go-libsql` requires cgo, which breaks the `CGO_ENABLED=0` static build, and its last push was April 2026. All three speak SQLite SQL, so with `database/sql` behind a `store` interface the swap is a driver change. Turso Cloud (hosted, proprietary) becomes relevant only for multi-node control planes needing embedded replicas.


## D6 — Secrets never enter the sandbox; credential injection is phase 2
The highest-leverage control in the research (RESEARCH §4 M6). The POC guarantees the negative half: pi keeps API keys on the host, containers get no host env, `~/.ssh`/`~/.aws` are not mounted. The positive half (sentinel → real token at the proxy for allowlisted hosts) needs TLS termination and a CA in the image; deferred with a documented gap.


## D7 — Egress enforced outside the sandbox, deny by default, no DNS inside
AgentCore's sandbox network was bypassed three times via DNS tunnelling. Podman: sandboxes sit on an `internal` network whose only exit is the proxy container. Firecracker: nftables on the tap allows only tcp/3128 to the host proxy. The proxy resolves names; the sandbox never gets a resolver.

Known limit: exfiltration through an allowlisted domain (pushing a branch to github.com) is not prevented.


## D8 — seccomp deny-list in guest-agent, Chromium exempt
Deny io_uring (Google kCTF: 60% of exploits), ptrace, process_vm_*, mount family, bpf, keyctl, userfaultfd, perf_event_open, module loading. Allow-lists break toolchains unpredictably; a deny-list costs microseconds and removes the worst surfaces. Chromium needs its own sandbox syscalls and is launched without the filter. `SBX_NO_SECCOMP=1` exists for debugging only.


## D9 — pi on the host, tools proxied into the sandbox (Design B)
Keeps LLM credentials out of the sandbox by construction and preserves the native TUI. pi already exposes the `operations` seam and ships Gondolin as a reference. Whole-process-in-sandbox stays a documented alternative for when third-party extension tools must also be contained.


## D10 — `user_bash` fails closed
pi's runner swallows a throwing `user_bash` handler and runs the command on the host (issue #9068, closed not-planned; verified in `dist/core/extensions/runner.js:717-743`). The extension's handler is wrapped in try/catch and returns a synthetic `exitCode: 1` result. Gate B has a regression test.


## D11 — grep is re-implemented, not delegated
`GrepOperations` cannot redirect the search: `grep.js:144` always spawns host ripgrep. The extension overrides the `grep` tool by name and runs `rg` inside the sandbox via `POST /exec`.

Upstream PR (`GrepOperations.search`) is worth filing.


## D12 — Browser inside the sandbox, one process per sandbox, one context per session
Measured: `chrome-headless-shell` launch 51 ms, new context 1 ms, new page 24 ms, ~80 MB per context (RESEARCH §3.4). Inside the boundary it obeys the egress policy. `--single-process` is never used (kills the renderer sandbox). Podman backend sets `SBX_CHROME_NO_SANDBOX=1` because the container already denies user namespaces; the VM plus container is the boundary there.


## D13 — `_snapshotForAI()` for accessibility snapshots
Same private Playwright API used by Playwright MCP; gives `e12`-style refs that `aria-ref=` locators resolve. `ponytail:` private API; fallback is `locator.ariaSnapshot()` plus client-side ref numbering.


## D14 — Build both musl targets from day one; x86_64 tested for real only on the remote box
Development is arm64-native on the M5. `make image-amd64` builds under qemu-user emulation inside the podman machine to prove the image; Firecracker itself needs KVM, so x86_64 execution is validated at Gate E on the Linux box.


## D15 — Repository scope
Qafas is its own repository and product. The dashboard's React/astryx scaffold was copied in once from another project, for the same UI library and theme setup; nothing is imported from it.


## D16 — Three tiers, native first (2026-09-08)
Local agents from Anthropic and OpenAI use the OS process sandbox (Seatbelt; Landlock/seccomp/bwrap), not containers. We add a `native` tier as the default for trusted workspaces, keep `vm` (containers) as the strong local tier and `remote` (Firecracker) for hostile or multi-tenant workloads. Selection is a fixed table (`crates/qafas/src/policy.rs`).

Revisit if Apple ships a fast VM restore.

Clarified 2026-10-20, what `vm` isolates: the boundary is a VM only where the container engine is itself one, which is macOS (the podman machine). On Linux `vm` is a container on the host's kernel, so code you merely do not trust, run by one team, can go there, but hostile code from several tenants belongs on `remote`. Placement is unchanged (on one host `untrusted` goes to `vm`, then `remote`, and a host that can serve both serves only `remote`, D25; across a fleet the control plane tries `remote`, then `vm`, then `native`, and never `native` for `untrusted`). `SBX_VM_RUNTIME` lets an operator put a sandboxing OCI runtime (gVisor, Kata) under the vm tier's sandbox containers, never the egress proxy; it is checked against the engine at start and `serve` refuses a name the engine lacks. gVisor passes the template scan and the escape battery except one probe, `kill -9 1` (a sandbox can end itself, nothing more; security.md, Known gaps).


## D17 — One agent-core crate serves both the guest and the native tier
Same exec/pty/fs/browser handlers and the same telemetry, with a `Spawner` that either hardens in `pre_exec` (VM) or wraps in the OS sandbox (native). The protocol stays identical, so the harness cannot tell tiers apart except by the `isolation` field.


## D18 — Detection is layered, boundary-first
Boundary signals (proxy, sandbox denial reports, seccomp kills, cgroup) are authoritative; in-sandbox signals (process tracking, path watches, canaries, eBPF) are enrichment. seccomp switches from EPERM to KILL_PROCESS for syscalls that have no benign use, so an attempt is both stopped and visible as SIGSYS; io_uring keeps EPERM because libuv probes it.


## D19 — eBPF via bpftrace, not a custom program
`bpftrace -f json` with an embedded script gives exec/exit/open/connect/ptrace/mount tracepoints in ~40 lines and no cross-compiled BPF object. Linux with BTF only (remote tier, native-Linux hosts).

Replace with an aya program only if bpftrace's overhead is measured to matter.


## D20 — Traces are OpenTelemetry-shaped, storage stays ours
SQLite events remain the source of truth; the control plane maps a session to an OTLP trace (`protocol.md` §1.2) for its own waterfall view and for optional push to any OTLP collector. No OTel SDK dependency.


## D21 — Tools are requested, probed and reported, never silently installed
`tools:["node@22"]` resolves against the host (native) or an image template (vm/remote); the reply lists `missing_tools`. On-demand installation inside the sandbox is phase 3.


## D22 — The harness, not the model, extends egress
`egress_allow` on the create request comes from harness configuration. A model cannot call `POST /sandboxes`; scoped tokens cannot create sandboxes.


## D23 — Idle sandboxes sleep, and wake on use (v4)
`auto_stop_secs` applies on every tier (native: kill the shim, workspace is the host dir; vm: `podman stop`; remote: Firecracker snapshot) with a daemon default (`SBX_AUTO_STOP_SECS`, 30 min), and `auto_delete_secs` (`SBX_AUTO_DELETE_SECS`, 24 h) is the grace period before a stopped sandbox is destroyed.

A request that reaches a `stopped` sandbox starts it first, in qafas, once, rather than in every SDK and harness. `paused`/`archived` remain explicit and answer 409.

Long-running sandboxes are reported through the alert pipeline (`sandbox.long_running`) instead of a parallel notification system: one store, one page, one metric, one Prometheus rule.


## D24 — Monitoring: hand-rolled Prometheus text, the control plane is the only scrape target, Langfuse via OTLP
Both binaries render Prometheus text by hand (no client library, D20 spirit).

Prometheus discovers targets from `GET /api/prometheus/targets` and scrapes every worker through `GET /api/hosts/{id}/metrics`, so the monitoring stack needs one network path (to the control plane VM) and the workers' `SBX_TOKEN`s never leave the control plane. Grafana dashboards and alert rules ship as files under `deploy/monitoring/`.

Trace export is one OTLP/HTTP pusher with a stored, admin-editable destination; Langfuse is that pusher pointed at Langfuse's OTLP receiver with basic auth, not a second exporter.

Profiling is Go `net/http/pprof` on the control plane; qafas profiling is `perf`/`samply` on the host (ponytail: `tokio-console` is the upgrade if async stalls ever need attribution).


## D25 — One pooled runtime per host, Firecracker first, one vocabulary
A host runs one pooled backend; when a Linux host could serve both podman (`vm`) and Firecracker (`remote`), `remote` wins and `vm` is dropped from its capabilities with a warning. Hosts advertise what they can actually do.

The product's default runtime is Firecracker: the control plane resolves `auto` as `remote` > `vm` > `native`, and the dashboard offers only the runtimes the live fleet advertises, Firecracker preselected. The wire values `native|vm|remote` are frozen (rows, events, metric labels, dashboards); the product names `process|docker|firecracker` are input aliases and the only labels a person sees.

Placement is by tier, snapshot presence and key limits; nothing falls back silently and daemon errors reach the client unchanged.


## D26 — Hosts, templates, sandboxes: the operator workflow (v4c)
Three nouns, in the order an operator meets them.

**1. Host.** The operator runs `qafas doctor --json` on the machine before anything else; it prints what it found (KVM, Firecracker, podman, process sandbox, bpftrace, huge pages, CPU, memory) and the runtimes those allow. The operator confirms or narrows the runtimes (`SBX_TIERS`); the daemon can never serve more than the capabilities allow, and Firecracker wins over Docker on a host that could do both (D25). At registration the host sends its capabilities (`HostRegister.caps`); the Hosts page shows them next to the served runtimes, so "why does this host not offer Docker" is answered on the page. Runtime tags are the host's advertised tiers; there is no separate label to keep in sync.

**2. Template.** What the API calls a snapshot the UI calls a template: a named image (from a registry reference or a Dockerfile) or a checkpoint of a live sandbox, built for one runtime. A template carries its runtime (`CreateSnapshotReq.runtime`, `SnapshotInfo.runtime`): the control plane builds it on the hosts of that runtime only, and a checkpoint is built only on the host that owns the sandbox. Firecracker templates get a memory capture and per-template warm counts (D25 phase 4b); Docker templates are podman images. `base` exists on every host.

**3. Sandbox.** Create picks a runtime, then a template of that runtime (only active ones, `base` first), then optional details. A Dockerfile can be pasted right there: the dashboard builds a template named after the sandbox, waits for it to become active with progress, then creates. The workspace is optional everywhere: Firecracker sandboxes receive files by upload, Docker and Process sandboxes get an empty working directory of their own unless a host directory is named, in which case it is mounted at the identical path. A host path is only meaningful for hosts on the same machine as the client, so the dashboard shows that control only for the Process and Docker runtimes and never requires it.


## D27 — Sizes: named or custom, enforced at the boundary, placement is tier + fit (v5)
A sandbox carries `SandboxLimits {cpus, mem_mib, disk_mib, pids}` from a named size (`micro|mini|medium|high`, `SBX_SIZES` overrides) or a custom triple; `medium` is the pre-v5 unit, so nothing changes for callers that say nothing.

Limits are set at create and re-applied when a pooled sandbox is handed out (one pool, not one per size); they are enforced where the workload cannot reach — cgroup v2 on `vm`, an in-guest cgroup written by the root guest agent plus a host `cpu.max` on `remote`, a cgroup leaf on Linux `native`, and qafas's own watchdog on macOS `native` (reported as `enforcement: daemon`; CPU uncapped there, documented).

API keys bound sizes (`allowed_sizes`, `max_*`) and violations are refused, never clamped.

The control plane keeps Σ limits per host (`committed`) and refuses a host once `committed + requested > caps × overcommit` (`SBX_OVERCOMMIT_*`, default 1.0) — placement stays one query over `hosts`+`sandboxes`, it just gained two sums; the winner is still the most free warm pool.

This amends D25's last sentence: placement is by tier, snapshot presence, key limits **and fit**.

Usage (`SandboxInfo.usage`, `sbx_sandbox_*` gauges) is sampled at the same boundary.

Deliberate ceilings: scratch on `vm`/`remote` is RAM-backed so `disk_mib` never exceeds `mem_mib` in practice; a pooled `vm` container keeps its creation-time tmpfs size; Firecracker guests keep the template's RAM/vCPU (sizes above template RAM are refused; a balloon is the upgrade); the bind-mounted workspace is unlimited.


## D28 — The debt pay-down (2026-09-18): the daemon's record is the record, usage is pushed
Every `ponytail:` marker was either upgraded or rewritten as `design:` (a recorded limit nobody intends to change); `/ponytail-debt` is the ledger of intent from now on.

Two additive contract changes came out of it (v5.1): the daemon's `201` carries `info` (its own `SandboxInfo` — name, labels, resolved timers, enforcement) so the control plane stores what the daemon holds instead of re-deriving defaults from the request; and the guest agent pushes `sandbox.usage` every 2 s while an exec is live (plus once at exec end), so `SandboxInfo.usage` and the control-plane row are ≤ 2 s old during a run, with the 5 s pull / 10 s heartbeat kept for idle sandboxes.

Structural changes that follow from it: the workload runs in a sibling cgroup leaf (`sbx/work`, agent in `sbx/agent`) so an OOM can never pick the agent; every exec is its own session (`setsid`), which is what lets a stuck session command die alone and fixed PTY execs; the macOS watchdog enforces `pids`; process attribution on the remote tier resolves lineage → session → pgid and counts what it cannot attribute instead of dropping it; events the control plane will not take are spooled to `<state_dir>/events.spool` (64 MiB) and replayed on the next success or every 30 s.

Not done on purpose: proxy keep-alive to upstream (clients reuse one proxy connection for different hosts, so a byte relay would answer from the wrong socket — needs response framing), per-key pool locks (no await under the lock, nothing to contend), the Firecracker balloon, per-size pools, a macOS CPU cap.


## D29 — Installable on a Linux server (2026-09-20): packages, images, and what rootful podman needed
Three packages per release, built by `scripts/package.sh` with nfpm from the same static binaries the tarballs ship: `qafas` (worker), `qafas-controlplane`, `qafas-cli` — `.deb` for Debian/Ubuntu/Mint, `.rpm` for RHEL/Rocky/Alma/Fedora, arm64 and amd64. Installing is the setup: the control plane's three tokens and the worker's token are minted in `postinstall`, the units are enabled and started, and a worker installed beside a control plane joins it in either order (`/usr/libexec/qafas/join-local-controlplane`).

Config files are conffiles (yours across upgrades); the guest image for the version rides in a unit drop-in (`SBX_TEMPLATE_IMAGE`) and in `/usr/share/qafas/templates.json`, so an upgrade moves the image with the daemon — they must match, because the egress proxy runs the `qafas` binary from the image.

The daemon pulls the image when the host has never seen it; an air-gapped host `podman load`s the release tarball, tagged with the same registry name.

Three container images (`controlplane`, `qafas`, `sbx`) and `deploy/docker/compose.yml` give the Docker route; the worker image drives the host's podman over its socket, so the sandboxes are host containers on the same path as the packages.

Tried and rejected: the worker running its own podman inside a privileged container — the nested podman cannot apply cgroup limits without controller delegation, and with `--cgroupns=host` its crun attaches a device program to the host's root cgroup (every process on the host lost `/dev/fuse` until a reboot).

Validated on Ubuntu 24.04 and Rocky 9 in Lima VMs.

Running the `vm` tier as root on Linux — which is what a service is — exposed three things the podman machine on macOS had hidden.

(1) The sandbox network is `internal`, so netavark makes no DNAT: the published `127.0.0.1` port that gvproxy forwards on macOS leads nowhere. Rather than give the host an address on that bridge (a sandbox could then reach host services), the daemon reaches guest agents through a policy-free CONNECT relay on the egress proxy container, the one thing already dual-homed on purpose; the relay serves only peers outside the sandbox subnet, only for targets inside it, and is chosen by probing at start. The connector carries the container name and a name→address table the backend keeps current across stop/start, so nothing above the backend changed.

(2) `keep-id` is a no-op under rootful podman: the sandbox is the host's real uid 1000. The workspace is therefore mounted as an idmapped mount (`idmap=uids=<owner>-1000-1`): the owner is uid 1000 inside, writes land as the owner — the macOS semantics. The image's `/root` is `0711` so a `/root/<dir>` workspace is reachable.

(3) SELinux-enforcing hosts refuse the bind mount unless the tree is relabelled or the container is unconfined; the sandbox container runs with `label=disable` because `:z` is a permanent change to the operator's files (security.md M42 records the gap).

Also from this work: the egress policy reaches the proxy as content (`SBX_POLICY_JSON`), not a host path, and the daemon finds the system podman socket on Linux without `SBX_PODMAN_SOCK`.


## D30 — Template security grades: a linPEAS-style checklist, not linPEAS (2026-09-24)
Does Qafas need something like linPEAS to tell whether a sandbox can be compromised, with a score per template?

The boundary is outside the sandbox (uid 1000, empty capability set, `no_new_privs`, seccomp, internal network), so a host privilege-escalation enumerator run inside reports mostly noise — setuid binaries and kernel exploit suggestions are moot there — and shipping an attacker toolkit into every image is wrong for an air-gapped product.

What does vary is the template: a user's image or Dockerfile can put a model API key in `ENV`, bake credentials in, add set-id programs or file capabilities, or drift from what the boundary assumes.

So: one POSIX script (`images/probe/scan.sh`, embedded in `qafas`) run through the ordinary exec path in a throwaway sandbox of the template on the host's own runtime; two classes of check — `boundary` (the tier's promise; one failure is grade `F`) and `hygiene` (the image's content; each failure lowers the grade); a letter, not a number, because a number invites comparisons the checks cannot support.

The one policy: `trust: untrusted` cannot use an `F` template (`409`); trusted work can, and sees the grade.

Scans run after every build before the row goes active, for `base` once per image digest at start, and on demand (`202`, background — the control plane's forwarding client has a 10 s timeout and a Firecracker boot plus scan can exceed it).

The scan sandbox is not a sandbox anyone holds: no events, so the probe itself raises no alerts; the one check that would have (a metadata request through the proxy) was dropped because the proxy's private-address refusal is enforced and unit-tested, and the direct request still tests the network boundary.

Grades are per host and runtime: a Firecracker rootfs is a `podman export`, which carries neither `ENV` nor xattrs, so the same Dockerfile grades `F` on `vm` and `C` on `remote` — the scan grades what the sandbox actually gets.

Not done: CVE scanning (a vulnerability DB in the air gap), scoring live sandboxes (their posture is derivable from the record; their behaviour is what the boundary detections watch).


## D31 — Internal mirrors are an operator's private-range allowlist, not a policy override (2026-10-06)
An air-gapped datacenter has no public addresses: its package mirrors (Nexus, Artifactory, a PyPI or npm proxy) sit on RFC1918, and the egress proxy refused every private address whatever `allow` said, so a sandbox could install nothing.

Options were to drop the private-address rule when a name is allow-listed, or to let the harness name ranges per sandbox. Both hand the internal network to whoever writes the request.

Chosen: `allow_private_cidrs` in the **host** `egress.json` only — a name must still be in `allow`, the address must be inside a listed range, and only RFC1918 and unique-local can be opened at all (loopback, link-local and CGNAT carry metadata endpoints and stay shut). `egress_allow` on a create request keeps adding names only. Contract v5.3, additive (security.md M44).


## D32 — The vm tier also runs on Docker Engine, as a dialect of the podman backend (2026-10-06)
The "Docker" quick start still needed podman on the host, because the worker drives the libpod API; most servers that would host a pilot have Docker and not podman, and podman-in-Docker was already rejected (D29).

Options were a second backend, or one backend speaking two dialects. The calls are the same dozen (containers, images, networks) with different request shapes, and every caller keys on the backend's name for the image model they share, so the podman backend learned Docker's dialect, chosen once at start from `/_ping` (podman answers with `Libpod-Api-Version`).

Two things do not translate. Docker has no idmapped bind mounts, so a Docker sandbox runs as its workspace's owner, and a root-owned workspace is refused rather than run as root. Docker always injects an embedded resolver on a user-defined network; on an `internal` one it forwards nothing since 26.0, so it resolves only sandbox-network names — a recorded deviation from D7 (security.md M45), with Docker < 26 refused.

Template builds on the vm tier moved from the podman CLI to the socket's Docker-compatible endpoints (both runtimes serve them), which also made templates work in the distroless worker container, on either runtime.


## D33 — On podman, no_new_privs is set per process, not on the container (2026-10-09)
On Ubuntu 24.04 (and Mint 22) with podman and crun, a sandbox could not signal its own processes: the guest agent's `killpg` for `timeout_ms` failed with EACCES, so a timed-out command ran to completion, and `kill`, `timeout` and test runners inside the sandbox failed the same way.

Cause: the container-wide `no_new_privileges` makes AppArmor stack podman's profile on the one Ubuntu ships for crun (`containers-default-…//&crun`), and the container profile only allows signals to its own, unstacked label. Docker (runc) and podman without the flag are unaffected.

The guest agent already sets `PR_SET_NO_NEW_PRIVS` on every process it starts (`harden::apply`, before seccomp), and a flag set inside the container, with no profile transition, leaves signals working — so the podman sandbox spec drops the container-wide flag and the workload keeps no_new_privs, as `images/probe/scan.sh` still checks. What loses it is the guest agent itself (uid 1000, no capabilities). The egress proxy container, Docker and Firecracker keep their settings.

What would change it: a podman/crun AppArmor profile that allows signals within the stacked label, on the distributions we support — then the container-wide flag comes back.


## D34 — Credentials are attached at the egress proxy, for bound hosts only (2026-10-20)
D6's second half. An agent has to `git push`, pull from a private registry or call an internal API, and until now the only way was to put the token in the sandbox, where the model can read it and send it to any allowed host.

Options, and why not:

- **The token in the sandbox** (env, a credential helper, a socket that hands it out): whatever the sandbox can ask for, the model can print.
- **Terminate TLS for every destination:** every blind tunnel becomes a man in the middle, pinning clients break everywhere, and nothing needs it; only the hosts a credential is for are intercepted.
- **A CA per sandbox or per run:** placeholders and the trust a warm sandbox holds would change on every start. The CA is per install instead (`<state_dir>/egress-ca/`, made once, the key `0600`).
- **A name-constrained CA:** the constraint would have to follow the route file, so every edit would mean a new CA and new placeholders. The CA gets a distinctive subject (`qafas egress CA <id>`), path length 0, and a key that never reaches a sandbox (it sits in the state directory and in the proxy container's environment).

Chosen (contract v5.4, `routes` in the host's `egress.json`; an operator decision, never a create request's):

- A route binds host globs and ports to a secret (`env://NAME` or `file:///path`, read once at start; `serve` and `doctor` refuse a route whose secret cannot be read) and/or to rules (method + path globs). It applies to the sandboxes whose trust it lists, `trusted` by default. The trust comes from the daemon's table per peer address (the shared proxies) or from the create (native). If the shared proxy cannot ask the daemon about its peer (an error, or no answer within 2 s), a route host is refused (`peer lookup failed`): handing it to the ordinary policy would make a route host that `allow` also lists a blind tunnel, past the rules. Only an address the daemon says nobody has is left to the ordinary policy.
- A route host is a name, an address, or `*.` followed by at least two labels (`*.example.com`); `*.com`, `*github.com`, `git*.com` and `*.*` are refused at start. So are two routes one connection could match (a host glob of one matches a host of the other, on a port and a trust both list): the first would win, and the other's rules and secret would silently never apply.
- For a sandbox it applies to, every CONNECT to a route host on a route port is intercepted, and every other way to that host is refused: another port, or plain HTTP. For any other sandbox the route host is just a name: refused unless `allow` (or its `egress_allow`) lists it, and then a blind tunnel as before.
- Inside the tunnel: the SNI must be the CONNECT host, ALPN is HTTP/1.1 only, and the `Host` (or absolute URI) of every request must be that host too, or a CDN in front of it could route the secret to someone else's site. The rules are checked on a path that must be canonical: `..`, `.`, empty segments, backslashes, escapes of characters that need none, `%25` followed by two hex digits (a second decoding would make `%252e` a `.`) and escapes that do not decode to valid UTF-8 (`%c0%ae`) are refused before the globs are tried, so `/org/*` cannot be walked out of. The rules see only the request line, so on a route with rules `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `X-Original-URL` and `X-Rewrite-URL` are removed. Only `Upgrade: websocket` is relayed; any other upgrade (`h2c` would carry requests the rules never see) is a 400 and an `egress.deny`, as is a target with no origin form.
- The sandbox holds a placeholder, `qafas_ph_<name>_<HMAC of the CA key>`, stable across restarts and different per install. The proxy replaces it in header values (an `Authorization: Basic` value is decoded first) and in the query, and adds the `inject` header when the request carried none; a copy of that header the sandbox sent without the placeholder is dropped (one that carries it is swapped like any other value). Only this route's placeholder becomes this route's secret.
- The request goes over TLS to the addresses the policy approved, verified against the system roots plus `SBX_EGRESS_CA_FILE`, never resolved again. On a route with a secret it asks for `Accept-Encoding: identity` whatever the client asked for, and drops `Range` and `If-Range`, so the response is plain, whole bytes; an upstream that codes it anyway (any `Content-Encoding` value but `identity`, any `Transfer-Encoding` but `chunked`) gets a 502 (the fallback, not the rule). The client gets the canonical reason phrase, never the upstream's. Every copy of the secret is overwritten in the response headers and body: raw, query-encoded, JSON-escaped, and the parts of its base64 (standard and URL) that only it determines at each alignment, which is what a Basic echo carries. Streaming, with the tail of each chunk held back so a secret split across two chunks is still whole when searched, and length-preserving, so `Content-Length` stays true. Redirects are handed back, never followed.
- One `egress.allow`/`egress.deny` per request, `{host, port, method, path, route, injected, bytes, duration_ms, peer}`, never a value. What a host reports to the control plane carries every route without its `secret`.
- Delivery: at acquire (and again on a wake), the sandbox's env gets the placeholders and `SSL_CERT_FILE` and friends, and `POST /ca` writes the CA and a bundle (system roots plus the CA) to `/tmp/qafas-ca` (the native tier: its own scratch, since its `/tmp` is the host's). Chromium is given the CA's key hash (`--ignore-certificate-errors-spki-list`); the limits below say what that trusts. Because it is delivered at acquire, a warm pool needs no refresh.
- The native tier's deny list (Seatbelt denies the read; bwrap covers a directory with an empty tmpfs and a file with `/dev/null`) has the state directory and every route's `file://` secret on it, next to the credential directories, so a workspace that contains them does not expose the CA key or a secret.

Known limits:

- HTTP/1.1 only: a client that will speak nothing but HTTP/2 fails to connect. One upstream connection per request.
- Only header and query values are rewritten: a placeholder in a request body (a JSON login form) goes out as it is. Request bodies, compressed or not, are forwarded untouched. The other way round, the secret is swapped into every header value and every query value of a request to a route host that carries the placeholder, whichever header or parameter that is.
- Method and path overrides are stripped only as headers: a `_method` query parameter or body field, which some frameworks read as the method, is not touched, so a rule that lists `POST` may also let such a framework see another method.
- After a WebSocket upgrade the stream is relayed without scrubbing.
- The scrubber knows the forms above and only whole copies of them. A route host that reflects the secret transformed otherwise (hex, HTML entities, line-wrapped base64, inside a compressed archive), or in part (a host that stores request headers and shows them back truncated or cut into pieces), would hand it back. The route host receives the secret by design; the rules decide which requests can carry it.
- Rules bind names, not services: another allowed name that reaches the same service is outside them, though it never carries the secret.
- A host glob that covers names other people control (`*.s3.amazonaws.com`, `*.github.io`) sends the secret to them. List exact hosts.
- Routes are per host, not per API key or tenant: any caller who can create a sandbox of a trust a route lists on that host receives the route's placeholder, and so the use of its credential.
- Clients that pin certificates, ignore the CA variables, or use their own store (Java's trust store is not configured) fail closed.
- Chromium matches the key hash against every certificate a server presents, not only the issuer of its leaf: measured 2026-10-20 with chrome-headless-shell 151 and Chrome 155, a server that sends its own self-signed leaf with the CA certificate appended loads. So the sandbox's browser accepts any server that sends the CA certificate along (the certificate is public: it is in the sandbox). The impact is bounded: nothing the secret protects ever enters the sandbox, and the browser can only be made to accept a server it could already reach through the proxy (an allowed host, or someone on the path to one). Upgrade on Linux: `libnss3-tools` in the image and the CA as a root in `$HOME/.pki/nssdb`, so a leaf must chain to it. A macOS native browser has no equivalent today short of the user's keychain.
- Rotation is deleting `<state_dir>/egress-ca/` and restarting: running sandboxes keep the old placeholders and CA, so recreate them.
- On the native tier the sandbox runs as the daemon's user. The state directory and each `file://` secret are hidden by path, but everything else the daemon's user can read outside the credential directories (most of `/etc`) a native sandbox can read too, so a copy beside the secret (an editor's backup, a rotated file) is exposed. Keep secrets in the state directory; `doctor` warns about one under `/etc` when the native tier is on.
- The vm tier's proxy container receives the secrets and the CA key in its environment (`SBX_ROUTES_JSON`), visible to whoever can inspect that container: the host operator.


## D35 — On Kubernetes a sandbox is a pod, served as the vm tier, by our own engine (2026-12-30)
Qafas ran sandboxes on single machines only. Teams also run clusters, and want the same sandboxes there, with the features of the `vm` tier.

Decision (contract v5.5): the `vm` tier gets a second backend, `kubernetes`. Each sandbox is one pod, made with plain REST calls to the API server, in one namespace that only holds sandboxes. A small unprivileged worker runs in each cluster and manages only that namespace. The tier keeps its name (D25). gVisor and Kata are optional, through `runtimeClassName`.

Why it is shaped so:

- The boundary is the podman container spec restated as a pod: uid 1000, read-only root, no capabilities, `RuntimeDefault` seccomp, no service account token, no resolver. Pod Security `restricted` admits it.
- The guest agent is put in by an init container, so any template image works.
- The egress proxy runs in the worker, as for Firecracker. NetworkPolicy lets a sandbox reach only the worker's proxy port, and lets only the worker reach the agent. Some cluster networks ignore NetworkPolicy, so the worker proves it at start, and each pod proves it again before its main container starts.
- A pod cannot see the client's disk, so the folder is uploaded to the same absolute path (D4). The reply says so (`workspace_mode`).
- Capacity is the figure the operator declares, not the node's. Requests equal limits unless the operator lowers the CPU request.
- Stop and start need a disk that outlives the pod: with a storage class each sandbox has a volume claim, stop deletes the pod and start makes it again. The claim carries what the new pod needs. Without a storage class there is no stop/start.
- A template from an image is that image. A template from a Dockerfile is built by a rootless BuildKit Job and pushed to a registry, in a namespace of its own, off unless a registry is configured. There is no template from a running sandbox: Kubernetes has no commit. A template runs by the digest that its verification pod resolved, so a moved tag changes nothing.
- A claim is signed with the worker's token: it decides which image and size the next pod gets, and others with rights in the namespace could edit it.
- A pod that dies does not delete the files: the sandbox becomes `stopped`.

Options, and why not:

- **[kubernetes-sigs/agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox)** (v1.0.15, API `v1beta1`): it manages pods and warm pools, which Qafas already does, and isolates nothing itself. Env on a claim forces a cold start, a claim has no size field, egress inspection is out of its scope, and every cluster would need its controller and cluster-wide CRDs.
- **A new tier name:** the names are frozen (D25).
- **Taking over the cluster:** the worker stays unprivileged and manages pods in its own namespace only.

Known limits:

- Stop keeps files on the volume only: processes, `/tmp` and `/dev/shm` are lost. The disk size holds only as far as the storage provisioner enforces it.
- Build steps are admin-trusted code: they run in a privileged namespace, outside the sandbox boundary and its egress policy. Only the optional admission policy stops a compromised worker from running a privileged pod there.
- A claim is bound to the worker's token: after the token changes, the stopped sandboxes made under the old one do not start.
- The warm pool serves the default size only: a running pod is not resized.
- A pod has no process limit of its own. A size's `pids` is not enforced; set the kubelet's `podPidsLimit`.
- One worker serves one host id: a Lease stops a second one, so the worker does not scale out.
- A kill at the memory limit can take the whole pod, and the sandbox stops with it.
- On a default runtime the boundary is a container on the node's kernel, as for `vm` on Linux.
- The guarantee against direct egress depends on a network plugin that enforces NetworkPolicy.

What would change it: a customer that requires agent-sandbox. Only the pod create, start, stop and destroy calls would change.


## D36 — Clusters join with a one-time token and connect outwards; the control plane relays (2026-12-30)
An added cluster can only connect outwards: nothing can dial into it. Every worker also used one shared host token and one shared signing secret, so one compromised cluster would expose the rest.

Decision (contract v5.5):

- An admin creates a join token for a host id. The worker swaps it for credentials of its own: a host token that works for that id only, and a signing secret that no other worker has. The token is spent when the host registers, so a lost reply costs nothing.
- The worker keeps a few idle outbound connections to the control plane. The control plane uses one as a connection **to** the worker and speaks plain HTTP on it (`qafas-tunnel/1`), so exec, preview and WebSockets work unchanged, with no new Go dependency.
- Clients cannot reach such a worker, so the control plane relays `/hosts/{id}/sandboxes/{sid}/…` to it. The client's per-sandbox token goes through, and the worker still checks it.
- Every Kubernetes worker uses the tunnel, the home cluster's too: clients outside a cluster cannot reach a worker pod. One code path, and the chart exposes only the control plane.

This amends D2: for a tunnel host the data path crosses the language boundary, through the Go control plane. Direct hosts are unchanged.

Options, and why not:

- **The control plane dials the cluster** (a LoadBalancer or NodePort per worker): needs an inbound route into every cluster.
- **The shared tokens for joined clusters:** whoever takes one worker could register as, and administer, every other.
- **A tunnel or multiplexing library:** a parked raw stream per connection is enough and adds no dependency.

Known limits:

- File and shell traffic of tunnel hosts passes through the control plane, which must be sized for it.
- Tunnel streams in use are not bounded.
- The tunnel is a raw upgraded stream. A proxy that passes only WebSocket upgrades blocks it.
- A compromised joined worker can still forge telemetry about its own sandboxes, the session label included. It cannot write events for another host's sandboxes.
- Hosts that do not join keep the shared tokens, the home cluster's worker included.

What would change it: a site whose proxy allows only WebSocket (then the tunnel moves to WebSocket binary frames), or relay traffic that one control plane cannot carry.


## D37 — Sandbox previews are served on their own origin (2026-12-30)
The control plane served `/preview/{id}/{port}/` beside the dashboard. A page served by a sandbox therefore ran in the dashboard's origin and could read the admin token from `localStorage` (reproduced in headless Chrome; v0.3.2 has it). Sandbox content is exactly what must not be trusted.

Decision (contract v5.5): a second listener, on its own port (`SBX_PREVIEW_LISTEN`, default `:7801`), serves previews and nothing else. The main listener only redirects `/preview/…` to it. Behind a proxy or a port mapping, `SBX_PREVIEW_URL` names the origin browsers use. The control plane refuses settings that would make both one origin.

Options, and why not:

- **`Content-Security-Policy: sandbox` on the same origin:** it breaks the preview's own cookies and same-origin requests.
- **A subdomain per sandbox:** it needs wildcard DNS and certificates, which an air-gapped site may not have.

Known limits:

- All previews share one origin, so a page of one sandbox can reach the preview of another in the same browser.
- One more port to open and, behind a proxy, to route. Behind a proxy that terminates TLS, `SBX_PREVIEW_URL` must be set.

What would change it: sites that can give wildcard DNS and certificates, and want previews separated per sandbox.

