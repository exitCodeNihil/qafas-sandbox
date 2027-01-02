# Kubernetes for Qafas: a pod per sandbox, across many clusters

## Status and how to resume

- **2026-12-30: built, reviewed and tested live on two clusters.** Branch `feat/kubernetes` (local commits, not pushed, no ticket), based on `main` at `27cd388`, release v0.3.2.
- All six phases are done. The "Progress log" at the end records what was run and what was seen; "Build contract" records the contract as built. Where it differs from "Design", the build contract and `docs/protocol.md` win.
- Not done, and why: the GitHub workflows (`release.yml` chart job, `e2e.yml` job `kubernetes`) cannot be run from a laptop; gVisor/Kata (`sandbox.runtimeClass`) was not tried; TLS on the control plane with the tunnel is covered by tests only; the OCI chart exists only after a release.
- Open decisions for the owner are at the end of the progress log.
- Test setup used: Rancher Desktop (context `rancher-desktop`, release `qafas` in namespace `qafas`, control plane on `localhost:30780`, previews on `localhost:30781`) and a kind cluster `qafas-east` in podman (its kubeconfig was in the session scratchpad; recreate it with `KIND_EXPERIMENTAL_PROVIDER=podman kind create cluster --name qafas-east`).

## Context

Qafas runs sandboxes on single machines today. You want it on Kubernetes, both on the cluster it is installed in and on extra clusters added from the dashboard.

Your choices: a pod per sandbox; one team's agents (gVisor/Kata optional); feature match with the `vm` tier; add clusters with a copied command; **other clusters can only connect outwards**. Claude builds and tests it with several agents that check each other's work.

**Effort: medium to large.** Pods are easy because `Backend` (`crates/qafas/src/backend/mod.rs`) is a clean seam. The larger parts are file upload, stop/start, template builds and the outbound tunnel.

## How clusters are added

A small unprivileged Qafas worker runs inside every cluster. It never takes over a cluster: it manages pods only in its own namespace.

| | Cluster it is installed in | Another cluster |
|---|---|---|
| How | `helm install qafas` starts the control plane and a worker | Dashboard → Hosts → **Add cluster**: name, CPU and memory to offer; copy the `helm` command |
| Joins | by itself | with a one-time token (1 hour), swapped for credentials valid for that cluster only |
| Connection | inside the cluster | the worker dials out to the control plane; nothing inbound to open |
| Remove | `helm uninstall` | **Remove** revokes access and shows the uninstall command |

Each cluster is one "host" to the control plane, so existing placement, capacity and offline handling apply. New: an optional `host_id` when creating a sandbox, to choose a cluster; without it, placement picks. Existing machines can sit alongside clusters.

```
 clients / SDKs ─► control plane :7800 ◄── outbound tunnel ── worker, cluster "east"
                        │                                       └ [sbx pod] [sbx pod]
                        └── direct ──► worker, home cluster
                                          └ [sbx pod] [warm pod]
```

## Why not agent-sandbox now

[agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox) (v1.0.15, API `v1beta1`) manages pods and warm pools, which we already do, and isolates nothing itself. [Env on a claim forces a cold start](https://agent-sandbox.sigs.k8s.io/docs/api/), claims have no size field, egress inspection is [out of scope](https://agent-sandbox.sigs.k8s.io/docs/getting_started/scope-and-layering/), and every cluster would need its controller and cluster-wide CRDs. Revisit if a customer requires it; only pod create/start/stop/destroy would change.

## Design

**Backend.** `crates/qafas/src/backend/kubernetes.rs`, serving the existing `vm` tier (names frozen, D25). Plain REST through `events::http_client_with` and `tls::client_config`, as `podman.rs` does. Config table `[kubernetes]`: `namespace`, `cpus`, `mem_mib`, `storage_class`, `workspace_roots`, `image_pull_secret`, `build_registry`. `SBX_VM_RUNTIME` becomes `runtimeClassName`. Capacity is the declared figure, not the node's.

**Pod.** The `libpod_spec` boundary: uid 1000, read-only root, no capabilities, `RuntimeDefault` seccomp, requests = limits; plus no service account token and no DNS. Must pass Pod Security `restricted`.

**Files.** Pods cannot see the client's disk, so the folder is uploaded to the same absolute path (D4). An init container prepares `workspace_roots` (`/home`, `/Users`, `/workspace`); other paths get a clear 409. New reply field `workspace_mode: mount|upload`; the SDKs switch to it from `isolation == "remote"`. Older SDKs would see an empty folder, so document the minimum version.

**Network.** The egress proxy runs in the worker, as for Firecracker. NetworkPolicy lets a sandbox reach only the worker on 3128, and only the worker reach 7777. Some cluster networks ignore NetworkPolicy, so at start a probe pod must reach 3128 and fail on 7700, or `serve` refuses to start.

**Stop/start.** With `storage_class`, each sandbox has a PVC: stop deletes the pod, start recreates it with files intact. Without one, stop is unsupported and `auto_stop_secs` must resolve to 0, or idle sandboxes would never be removed. The agent token is derived by HMAC from the worker secret and sandbox id, so a restarted worker can re-adopt (`livetable::plan`).

**Changing pod IPs.** A new `Connector` looks the IP up in `RelayTable`. `peer_of` and `internal_events` (`api.rs`) read a fixed `peer_ip` and must use the current one. Docker and rootful podman may already have this bug; a test comes first.

**Pool.** Warm pods are `medium`; other sizes start cold, through one new trait method used by `Pool::acquire`.

**Templates.** Image: used directly. Dockerfile: rootless BuildKit Job pushing to `build_registry`, in its own namespace, off by default. From a live sandbox: refused, as Kubernetes has no commit.

**Tunnel.**
- The worker keeps a few idle outbound HTTPS connections to `GET /api/hosts/{id}/tunnel`, upgraded to raw streams, and serves its normal API on them. It opens a replacement as each is used.
- `registry.TransportFor` returns a transport whose `DialContext` takes one of those streams. Exec, preview and WebSockets then work unchanged, with no new Go dependency. `do` and `Acquire` must use the same path.
- Clients cannot reach the worker, so its `public_url` becomes `<control plane>/hosts/{id}`. A new control-plane route forwards only `/hosts/{id}/sandboxes/{sid}/…`, with the client's own per-sandbox token; the worker still checks it.
- Cost: file and shell traffic for those clusters passes through the control plane. The home cluster stays direct.

**Credentials per cluster.** Today every worker shares `SBX_HOST_TOKEN` and the secret that administers all workers, so one compromised cluster would expose the rest. Joined clusters get their own pair, stored on the `hosts` row; `hostAuth` ties the token to that host id, including on events. Existing hosts keep working with the shared tokens.

**Known gap.** Pods have no process-limit field; use the kubelet's `podPidsLimit`. `doctor` and the docs say so.

## Working with several agents

`CLAUDE.md` roles apply: the lead session plans, reviews and runs every gate itself.

| Agent | Works on |
|---|---|
| Lead | contract commit, reviews, gates, live cluster tests |
| Daemon (Opus) | `crates/` |
| Control plane and clients (Sonnet) | `controlplane/`, `sdk/`, `web/` |
| Packaging and docs (Haiku) | `deploy/helm/`, `.github/`, `docs/` |
| Validator (fresh, did not write the code) | tries to break each phase |

- Nobody starts before the phase's contract is agreed. Builders then work in parallel, each in its own git worktree.
- **Cross-validation:** the validator gets the diff and this plan, not the builder's conclusions. Phases 2 and 3 also get a security pass: sandbox escape, NetworkPolicy, tunnel routing, tokens used against another cluster.
- A finding counts once it is reproduced. A phase closes when the lead has run its checks and recorded the output here.
- Only the lead touches live clusters, so tests do not collide.

## Phases (one branch each, tests green before the next)

1. **Contract and groundwork.** D35 (pods), D36 (joining and tunnel, amending D2's data path); protocol v5.5 in `docs/protocol.md`, `crates/proto`, `controlplane/internal/events/types.go`, `sdk/ts/src/types.ts`, `web/src/lib/types.ts`; `workspace_mode` in all SDKs; `peer_ip` test and fix.
2. **Core backend**, home cluster, basic Helm chart in `deploy/helm/qafas`. *First demo.*
3. **Multi-cluster:** join tokens, per-cluster credentials, tunnel, `host_id`, dashboard Add/Remove cluster. *Second demo.*
4. **Stop/start and worker restarts.**
5. **Templates.**
6. **Release and docs:** chart publishing and air-gap `.tgz` in `release.yml`, `release-please-config.json`, deployment, air-gap and security docs.

## Local test setup

| Role | Cluster | Notes |
|---|---|---|
| Home cluster | **Rancher Desktop** (context `rancher-desktop`) | installed, not running on 2026-12-24. Its k3s normally includes a storage class and enforces NetworkPolicy; confirm both |
| Added cluster | one throwaway `kind` cluster in podman, own kubeconfig file | no inbound route, so it really tests the tunnel |

- Start Rancher Desktop with Kubernetes enabled. Check first whether anything else runs in it; use only our own namespaces and always pass `--context` explicitly. The other 6 contexts are never touched.
- Rancher Desktop and podman both offer a Docker socket, so set `SBX_RUNTIME_SOCK` explicitly in `vm` regression tests.
- To install: `rustup`, then `make tools` (zig, `cargo-zigbuild`), and `kind`.
- The Mac has 24 GB of memory; podman's machine has 4 CPUs and 6 GB. Ask before resizing either VM, since that restarts other containers.
- Use ports other than 7700/7800 so the demo in `~/qafas-demo` keeps working.
- Commit only when you say so; nothing is pushed.

## Verification

- **Unit:** pod spec, path refusal, idle TTL without storage, token derivation, pool sizes (fake API server like `fake_engine`); join token single use and expiry; a cluster's token refused for another host id; tunnel forwarding including WebSockets.
- **One cluster:** `tests/escape.mjs` with no escapes (host-home probes adapted); a folder's files visible; allowed host 200, blocked 403; ten concurrent creates; worker refuses to start with the NetworkPolicy removed.
- **Two clusters** (Rancher Desktop plus `kind`): add the second through the dashboard in a browser, using the copied command. It has no inbound route. Create there by `host_id`, then run exec, shell, upload, preview and `events --follow`. Kill the tunnel: it reconnects. Stop the cluster: shown offline and skipped. Remove it: its token is rejected.
- **Restart:** stop, start and worker restart keep files, and egress events name the right sandbox.
- **Regression:** `make test` and existing e2e jobs; new `kind` job in `.github/workflows/e2e.yml`.

## Build contract (v5.5, frozen 2026-12-30)

Builders implement exactly this. A change needs the lead.

### Changes to the design above

- **Every Kubernetes worker uses the tunnel, the home cluster too.** Clients outside a cluster cannot reach a worker pod, so the control plane relays for them. One code path; the chart exposes only the control plane.
- **Agents share one working tree** with strict path ownership (no worktrees: a second Rust `target/` costs a full rebuild). Only one builder at a time in `crates/`.
- **The guest agent is injected**: an init container copies `/usr/local/bin/guest-agent` from the base image into a volume, so any template image works.
- **The NetworkPolicy check uses a canary port** (3127), because the worker API listens on loopback in tunnel mode.

### Wire changes

| Where | Change |
|---|---|
| `CreateSandboxReq` | `host_id?: string`. Control plane only: place on that host. Unknown → `404 {"error":"unknown host \"x\""}`. The worker ignores it. |
| `CreateSandboxResp` | `workspace_mode: "mount" \| "upload"`. Absent (old worker) → the SDK keeps its old rule (`upload` when `isolation == "remote"`). `upload`: the SDK sends the working directory as a tar after create. |
| `backend` fields | new value `kubernetes` (`HostRegister`, `SandboxInfo`, `CreateSandboxResp`, `SnapshotInfo.runtime` stays `vm`). |
| `HostCaps` | `kubernetes: bool`. |
| `HostRegister.url` | `tunnel://<host_id>` when the worker runs with the tunnel. |
| `Host` (control plane) | `connection: "direct" \| "tunnel"`, `connected: bool`, `joined: bool`. |

### Control plane routes (new)

| Route | Auth | Behaviour |
|---|---|---|
| `POST /api/hosts/join-tokens` | admin | `{"host_id"}` (`[a-z0-9][a-z0-9._-]{0,63}`) → `201 {"host_id","join_token":"qjt_<48 hex>","expires_at"}`. TTL `SBX_JOIN_TTL_SECS` (3600). A host of that id that already joined or registered → `409`. A pending token for the id is replaced. Only the SHA-256 is stored. |
| `GET /api/hosts/join-tokens` | admin | `[{"host_id","expires_at"}]`, unexpired and unused. |
| `DELETE /api/hosts/join-tokens/{id}` | admin | `204`. |
| `POST /api/hosts/join` | none | `{"host_id","join_token"}` → `200 {"host_id","host_token":"qht_<48 hex>","token":"<48 hex>"}`. Single use, consumed atomically. Wrong, used or expired → `401 {"error":"invalid join token"}`. |
| `DELETE /api/hosts/{id}` | admin | `204`. Removes the host row and its credentials, closes its tunnel streams, marks its live sandboxes destroyed. |
| `GET /api/hosts/{id}/tunnel` | host | see Tunnel. |
| `ANY /hosts/{id}/sandboxes/{sid}` and `/hosts/{id}/sandboxes/{sid}/{rest...}` | none (the worker checks the per-sandbox token) | Forwards to the worker's `/sandboxes/{sid}/{rest}`, WebSocket upgrades included. Tunnel hosts only, else `404`. Not connected → `502 {"error":"host x is not connected"}`. |

**Per-host credentials.** A joined host has its own `host_token` (worker → control plane) and `token` (control plane → worker admin bearer; the worker signs per-sandbox tokens with it). Table `host_credentials(host_id PK, join_sha256, join_expires_at, host_token_sha256, token, joined_at)`.

**Host auth.** A bearer is either the shared `SBX_HOST_TOKEN` (legacy hosts) or one joined host's `host_token`. A joined host's token works only for its own id: `register` body `host_id`, `heartbeat` and `tunnel` path id must match (`403`), and `host_id` on every ingested event is overwritten with it. The shared token is refused (`403`) for an id that has joined credentials. Every control-plane call to a worker uses that host's `token` when it has one, else `SBX_TOKEN_SECRET`.

**Endpoints.** For a tunnel host the control plane rewrites `endpoint` in the create reply and in every `SandboxInfo` it returns to `<public base>/hosts/{host_id}/sandboxes/{id}/agent` and returns `tls_fingerprint: ""`. `<public base>` is the existing `publicBaseURL(r)`.

**Relay replies (added 2026-12-30).** On the relay route the control plane rewrites two fields in JSON replies from the worker, because the worker only knows its in-cluster address: `url` in the reply to `POST …/sandboxes/{sid}/preview` becomes `<public base>/preview/{sid}/{port}/` (the control plane's existing preview proxy), and a top-level `endpoint` (the `SandboxInfo` from `GET …/sandboxes/{sid}` and `POST …/start`) becomes the relay endpoint.

**Worker route (added 2026-12-30).** `GET /sandboxes/{id}/events/ws`: the event stream of one sandbox, for the admin token or that sandbox's token. The SDKs use it instead of the root `/events/ws` when the endpoint is a relay endpoint.

**Version.** The control plane's `GET /healthz` also returns `version`.

### Tunnel

```
worker → cp   GET /api/hosts/{host_id}/tunnel HTTP/1.1
              Authorization: Bearer <host token>
              Connection: Upgrade
              Upgrade: qafas-tunnel/1
cp → worker   HTTP/1.1 101 Switching Protocols  (+ Connection: Upgrade, Upgrade: qafas-tunnel/1)
              ... the stream is parked; no bytes either way ...
cp → worker   "GO\n"        when the control plane needs a connection
worker → cp   "OK\n"        within 5 s, else the control plane closes it and takes another
              then plain HTTP/1.1 on the stream: control plane is the client, the worker's API router the server
```

- Worker: keeps `tunnel_idle` (4) parked streams; opens a replacement when one gets `GO`; closes and replaces a parked stream after 25 to 35 s; backs off 1 to 10 s on failure, 30 s on `401`/`403`.
- Control plane: at most 16 parked streams per host; takes the newest; waits up to 10 s for one; drops dead ones. `connected` = at least one parked or active stream.
- All worker traffic goes through one helper in `registry` (base URL plus transport per host), so exec, preview, snapshots, metrics and WebSockets work on both kinds of host.
- ponytail: a raw upgraded stream. A proxy that passes only WebSocket needs framing; upgrade path: WebSocket binary frames.

### Worker configuration (environment; `[kubernetes]` in `qafas.toml`)

| Variable | Meaning |
|---|---|
| `SBX_K8S_NAMESPACE` | namespace for sandbox pods. Set → the `vm` tier is served by the `kubernetes` backend |
| `SBX_K8S_CPUS`, `SBX_K8S_MEM_MIB` | capacity this cluster offers (reported as `caps.cpus`/`mem_mib`, and the size ceilings) |
| `SBX_K8S_POD_IP` | the worker pod's IP (downward API); sandboxes get it as their proxy address |
| `SBX_K8S_STORAGE_CLASS` | PVC per sandbox for stop/start; empty = no stop/start |
| `SBX_K8S_CPU_REQUEST_PERCENT` | CPU request as a percentage of the CPU limit, 1 to 100, default 100 (no overcommit). Memory request always equals its limit |
| `SBX_K8S_WORKSPACE_ROOTS` | default `/home,/Users,/workspace` |
| `SBX_K8S_IMAGE_PULL_SECRET` | optional |
| `SBX_K8S_BUILD_NAMESPACE`, `SBX_K8S_BUILD_REGISTRY`, `SBX_K8S_BUILD_REGISTRY_PULL` | Dockerfile templates; empty = refused |
| `SBX_K8S_API_URL`, `SBX_K8S_TOKEN_FILE`, `SBX_K8S_CA_FILE` | default to the in-cluster service account; for tests |
| `SBX_VM_RUNTIME` | `runtimeClassName` of sandbox pods |
| `SBX_TUNNEL=1` | connect to the control plane by tunnel; API listens on `127.0.0.1` |
| `SBX_JOIN_TOKEN` | one-time token; exchanged at first start, result kept in `<state_dir>/join.json` (0600) and used from then on |

### Pods

- Name `sbx-<id, "_" → "-">`. Labels `qafas.dev/role=sandbox`, `qafas.dev/host=<host_id>`, `qafas.dev/sandbox=<id>`; probe pods add `qafas.dev/probe=true`.
- Pod: `automountServiceAccountToken: false`, `enableServiceLinks: false`, `restartPolicy: Never`, `dnsPolicy: None` with nameserver `127.0.0.1`, `runAsUser/Group 1000`, `runAsNonRoot`, `fsGroup 1000`, seccomp `RuntimeDefault`, grace 2 s, optional `runtimeClassName`.
- Containers (init and main): `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, drop `ALL`; memory request = limit, CPU request = limit × `SBX_K8S_CPU_REQUEST_PERCENT`.
- Init container (base image): copies `/usr/local/bin/guest-agent` to `/qafas/` and creates the workspace roots and `home/agent` on the work volume. Main container command: `/qafas/guest-agent`.
- Volumes: `/tmp` and `/dev/shm` memory-backed; one work volume (emptyDir, or the PVC) holding the workspace roots and `/home/agent`; one volume for the injected guest agent.
- Env: what `sandbox_env` gives the vm tier, with the proxy at `http://<SBX_K8S_POD_IP>:3128`.
- Agent token: `hex(HMAC-SHA256(worker token, "agent:" + sandbox id))`.
- Must be admitted by Pod Security `restricted`.

### NetworkPolicy (created by the chart, checked by the worker)

- Sandbox namespace: deny all; sandbox pods may open TCP 3128 to the worker pod only; only the worker may open TCP 7777 to them.
- Worker: ingress from the sandbox namespace on 3128 and 3127 only.
- At start the worker runs a probe pod with the sandbox labels. It must connect to `<pod ip>:3128` and must **fail** to connect to `<pod ip>:3127` (the canary, which answers `200`). Exit code 0 = good, 10 = proxy unreachable, 20 = canary reachable (NetworkPolicy not enforced). Anything but 0: `serve` exits with the reason.

### Path ownership

| Builder | Paths |
|---|---|
| Daemon | `crates/**`, `policy/`, `images/` |
| Control plane | `controlplane/**` |
| Clients | `sdk/**`, `pi-extension/**`, `bench/`, `tests/*.mjs` |
| Dashboard | `web/**` |
| Packaging and docs | `deploy/**`, `.github/**`, `docs/**` (not `docs/plans/`), `README.md`, `Makefile`, `scripts/**` |
| Lead | `docs/plans/**`, commits, live clusters |

## Progress log

- 2026-12-30 13:45 GST: branch created; tools installing; Rancher Desktop starting (moby, 4 CPUs, 8 GB, Kubernetes on).
- 2026-12-30 14:05 GST: plan and contract committed (`89ee8ab`). Rancher Desktop is ready and empty (k3s 1.37.4, docker runtime, `local-path` storage class). Wave 1 builders started: daemon core, worker tunnel and join (separate worktree), control plane, clients, dashboard, chart.
- 2026-12-30 14:20 GST: hand-made prototype on Rancher Desktop proved the pod and network design: a pod with the contract's settings is admitted under Pod Security `restricted` and the 0.3.2 guest agent runs in it (injected by init container, uid 1000, read-only root); kube-router enforces the policies (sandbox reaches only worker:3128; canary, internet, kube API, DNS refused; other namespaces cannot reach 7777 or 3128); with the policies removed the canary is reachable. Prototype namespaces deleted.
- 2026-12-30 14:40 GST: dashboard, chart and clients builders finished (not yet validated live). Lead fixed `worker.capacity.memMib` in the chart. Clients builder found two contract gaps for tunnel hosts (root `/events/ws`, preview URL); contract extended (relay replies, per-sandbox events route). Java SDK not compiled: no Java or Maven on this Mac.
- 2026-12-30 15:00 GST: worker tunnel and join builder finished in worktree `.claude/worktrees/agent-afa37ea7b2c70e57b` (patch saved; merge waits for the daemon core builder). Two validators (Opus) reviewed the chart and the client changes; findings sent back to their builders.
  - Daemon items for the merge step: apply the tunnel/join diff; `/metrics` must need the token when the tunnel is on; force the loopback listener only with the Kubernetes backend (a Podman/Docker worker's proxy container posts to the host API); `join.json` records the SHA-256 of the join token it came from, and a different `SBX_JOIN_TOKEN` triggers a fresh join (so a removed cluster can be re-added); new subcommand `qafas ready` (exit 0 when `127.0.0.1:<port>/healthz` answers) for the chart's readiness probe; check the 7 clippy errors reported in `agent-core`.
- 2026-12-30 15:35 GST: all six wave-1 builders done; chart and client fix rounds done. Daemon merge agent running (tunnel diff onto the Kubernetes backend, plus: metrics token, loopback rule, re-join, `qafas ready`, per-pod NetworkPolicy gate in the init container, host id check). Security validator running on the control plane.
  - **Live test 1 (this Mac, native tier, no cluster): real control plane + real tunnel worker.** Passed: join with a one-time token (replay refused, `join.json` 0600), worker listens on 127.0.0.1, host shows `tunnel · connected`; `sbx run --host east`; exec, 1 MiB file round trip and `GET` sandbox through the relay with the per-sandbox token; endpoint rewritten in create, get and list; no token / wrong token → 401; unknown host → 404; path tricks on the relay → 400 or the dashboard page, never a worker admin route.
  - **Live test 2 (browser, same setup): dashboard.** Passed: Add cluster (name validation, command with token and expiry, Pending list), cluster appears when the worker joins, Create Sandbox with the Host picker, Run command from the sandbox page, Remove (host gone, sandbox marked destroyed, worker logs that it was removed).
  - Found: `GET /api/hosts` returns `null` when there are no hosts (in `main` too), so the Hosts page shows no empty state. To fix in the control plane (`[]`).
- 2026-12-30 15:50 GST: security validator (Opus) attacked the control plane. Sound: join single-use under concurrency, host binding, relay path guards, tunnel stream cap, migration. Reproduced and sent back for fixing: SSRF through a joined host's register URL; unbounded worker replies (29 GiB heap); an event without `data` breaks alerts and sessions for all hosts (also in `main`); event id/time tricks that hide another host's alerts; heartbeat `api_key_id`/`created_at` trusted; `dialTunnel` without a deadline; origin-wide headers passing the relay; cut JSON on rewrite; a joined host claiming any tier; metric label growth; no body limits; database file mode.
  - Contract additions from it: joined hosts register only `tunnel://<own id>`; `POST /api/hosts/join-tokens` takes optional `tiers` (default `["vm"]`) and the host's tiers are limited to them; relay reply headers are an allowlist.
  - **Open, older than this work (in v0.3.2): `/preview/...` serves sandbox content in the dashboard's origin**, so a page in a sandbox can read the admin token from `localStorage` (reproduced in headless Chrome). Planned fix, as its own commit after the control plane batch: serve previews on a separate listener (own origin), `SBX_PREVIEW_LISTEN`, with chart and docs. Needs the user's review because it adds a port.
  - Accepted limit to document in `docs/security.md`: a compromised joined worker can forge telemetry about its OWN sandboxes, including the session label; it cannot write events for another host's sandboxes.
- 2026-12-30 16:55 GST: **first real install on Rancher Desktop** (chart, images built from the branch: `qafas.local/{controlplane,qafas,sbx-base}:dev1`; values in the scratchpad `dev/values-home.yaml`: pool 1, capacity 3 CPUs / 6144 MiB, CPU request 10 %, control plane on NodePort 30780).
  - Passed: install ready in about 20 s (probe pod passes, base template graded A, warm pod); `helm uninstall` leaves nothing (namespace, PVCs, pods gone); reinstall clean; `helm upgrade` restores deleted policies and keeps generated tokens.
  - Passed, direct on the worker (port-forward): `tests/escape.mjs` 24 probes, all contained and alerted; path outside the roots → 409; cold create 2.2 to 2.7 s; ten concurrent creates all 201 in 2.7 s, each exec in its own pod, deletes leave only the warm pod; egress allow/deny; the proxy refuses 127.0.0.1, `[::1]`, `0.0.0.0`, its own pod IP, the canary, the Kubernetes API and the control plane service; directly only 3128 connects; `git ls-remote`, `uv pip install` work; `/metrics` without token → 401.
  - Passed, through the control plane and tunnel: `sbx run` from a Mac folder (files uploaded to the same path; copy notice; nothing copied back), sizes, `--trust untrusted`, `--host home`, unknown host → 404, `native` → 409; `sbx shell --keep`, rejoin by id, `sbx events`, API exec; Python SDK: `host_id`, upload/download, 3 MiB file, sessions, preview by header and by cookie flow (401 without token), `info()` endpoint rewritten.
  - **Found live, fixed or being fixed:** (1) the per-pod NetworkPolicy gate failed open (canary tried before the pod network was up, then the proxy answered): with the egress policies deleted a new sandbox started and reached the internet. Sent back to the daemon builder with the required logic. (2) This Mac's WARP DNS answers `::` for AAAA, so the proxy refused allowed hosts ("resolves to non-public address ::"), as in the 0.3.2 demo; the test cluster's CoreDNS got a `coredns-custom` override that returns no AAAA. Not a code change. (3) A control plane image built while its builder was mid-edit left a stale column in the test database; reinstalled. Lesson: build images only from a finished tree.
  - Control plane security batch: all 13 items fixed with tests. Follow-ups for the daemon sent: reject non-object `data` on the client event route; drop spooled batches answered 400/413.
  - Not yet run: Python `events()` (needs the `stream` extra), Java SDK (no JDK), second cluster, stop/start, templates.
- 2026-12-30 17:20 GST: daemon validator (Fable) found no sandbox escape. Sent back for fixing: removed host keeps sandboxes; failed pod delete never retried (reconcile on the reaper tick); 409 on create deletes a pod; reused pod IP; capacity keyed on the wrong test; agent token derived from a possibly weak worker token (refuse `dev`/short tokens on Kubernetes, `PR_SET_DUMPABLE 0`); proxy: allowlist check before DNS (also in `main`: a blocked name still became a DNS query), header timeout, per-peer connection cap; deny the worker pod IP and API server address; event size cap and split on 413; join reply checks. Gate fix (proxy first, canary must stay blocked 3 times) is built into image `dev2`; live re-test pending.
  - Lead changes to the chart: RBAC trimmed to what the code calls (pods create/get/list/delete; PVC verbs kept for stop/start); worker pod `ndots: 1`.
  - Event stream through the relay tested live: a sandbox token sees only its own sandbox; refused on another's.
- 2026-12-30 17:50 GST: more live results on Rancher Desktop (images `dev2`).
  - **Gate fixed and confirmed:** with the sandbox egress policies deleted a create fails in 12 s with "NetworkPolicy is not enforced for this pod: init exited 20 … reached <ip>:3127", the pod is removed; with the policies on it passes. Cost: cold create went from 2.2 s to about 7 s, because kube-router drops (not rejects) the canary connect and each of 3 passes waits 1 s. Sent back: 0.3 s canary timeout, shorter sleeps.
  - Lead mistake found live: `ndots: 1` on the worker pod broke the lookup of the control plane's Service name (the worker is a musl binary: no search-list fallback), so the restarted worker could not register. Reverted.
  - Passed: memory limit (process OOM-killed, sandbox survives), fork bomb stops at 488, read-only root, no capabilities, `NoNewPrivs`, seccomp filter, no service account token, no resolver, kubelet and API server unreachable; event stream of one sandbox through the relay; worker pod deleted → sandbox pods gone in 4 s, worker back and connected in 10 s, old sandboxes marked destroyed, old token 404; control plane restarted → worker reconnects in 15 s, a live sandbox keeps working.
  - Found: filling `/tmp` (tmpfs sized at the whole memory limit) OOM-kills the pod, agent included. Sent back: `/tmp` = min(disk, mem/2), `/dev/shm` = min(512, mem/4); `sandbox.destroyed` carries the pod's termination reason.
  - Docs builder (Sonnet) started on `docs/**`.
- 2026-12-30 18:35 GST: images `dev3` (all review fixes). Confirmed live on Rancher Desktop: cold create about 4 s; gate still fails closed; full `/tmp` is ENOSPC and the sandbox survives; `/proc/1/{mem,environ,maps}` denied; a name that is not allowed is refused in 4 ms without a DNS query.
  - **Second cluster: kind `qafas-east` in podman** (own kubeconfig in the scratchpad `dev/kind-east.kubeconfig`, kindnet CNI, CoreDNS patched for the same AAAA workaround). Added through the dashboard: Add cluster → the copied command with the local chart and images → `east` joined, tunnel, connected; kindnet enforces the policies (probe passed).
  - Passed across two clusters: `sbx run --host east` with upload and egress; `sbx shell --host east`; events carry `host_id: east`; the pod is in kind, not Rancher Desktop; automatic placement spread six sandboxes (east 4, home 2); `high` on east (offers 2 CPUs) → 503 with the reason; **outage**: node container stopped → east `connected: false` in 12 s, exec → 502 "host east is not connected", automatic placement uses home, east back and connected 39 s after start, its old sandbox marked destroyed.
  - Polish noted: create with `host_id` of a disconnected host answers "no host serves the vm runtime" (should name the host).
  - Builders running: daemon stop/start with PVC (Opus, fresh); dashboard small fixes. `tests/escape.mjs` can now run through the control plane (optional 5th argument: host id).
- 2026-12-30 19:10 GST: images `dev4`. **Stop/start live on Rancher Desktop** (`sandbox.storageClass=local-path`): claim per sandbox, Bound, sized from `disk_mib`; stop 204 in 3.9 s (pod gone, claim kept, `auto_stop_secs` 1800); exec on a stopped sandbox starts it in 4.2 s with files, mode 0600, `~` and env intact; egress events attributed at the new address; delete removes pod and claim. **Worker restart with volumes:** running → parked and resumed (old token works), stopped → stays stopped and wakes on use, `auto_delete_secs: 0` → destroyed, an orphan claim with the host's labels is deleted within 14 s.
  - Passed earlier today on `dev3`: remove `east` (host gone, sandbox marked destroyed, token 404, worker destroyed its pods after 72 s) and re-add with a new token via `helm upgrade` (joined again in 9 s); `tests/escape.mjs` through the control plane on both clusters, 24 probes each, all contained and alerted (kube-router and kindnet).
  - Running: templates on Kubernetes (daemon, Opus, fresh); preview listener on its own origin (control plane, Sonnet, fresh). A copy of `controlplane`, `web`, `deploy`, `docs` before the preview change is in the scratchpad `snap-k8s/`, so the preview fix can be its own commit.
- 2026-12-30 19:50 GST: images `dev6` on home. 
  - **Previews on their own origin** (control plane, Sonnet): `SBX_PREVIEW_LISTEN` (`:7801`), `SBX_PREVIEW_URL`; the main port redirects with 307. Live in a real browser signed in to the dashboard: a hostile page served from a sandbox on `east` ran at `localhost:30781`, read `null` for the admin token and could not call the admin API; the old-style link redirected. Chart: preview port on the Service, `controlplane.previewUrl`, `controlplane.service.previewNodePort` (with a NodePort the URL must be set).
  - **Templates live on Rancher Desktop** (daemon, Opus): image `python:3.12-slim` → active in 12 s, grade A, sandbox runs, same image after stop/start, delete while in use 409; `alpine:3.20` → error naming `/bin/bash`; a missing tag → the pull error; from a sandbox → 409; Dockerfile → rootless BuildKit Job, pushed to a local registry (`registry:2`, NodePort 30500, push by Service name, pull by `localhost:30500`), active in 28 s, sandbox runs the installed package; a failing `RUN` → error with the log tail; Jobs cleaned up. Chart: `build.*`, `templates/build.yaml` (namespace Pod Security `privileged`, Role: jobs create/get/delete, pods list, pods/log get).
  - Stop/start also passed on `east` (kind, `standard` class) through the tunnel.
  - **Regression on this Mac, existing tiers, new daemon and control plane, direct (no tunnel):** every component's test suite passes; `sbx run` on `vm` (podman) and `native` with the folder mounted (file appears locally, no upload); untrusted → vm; `--host`; `tests/escape.mjs` native, vm direct and vm through the control plane: all contained and alerted; vm stop → transparent start with egress events attributed after the restart; `pause` → "pause needs the remote tier"; preview on the new origin and the 307; ten concurrent creates; SIGTERM leaves no sandbox container.
  - Docs round two done (D37, M58–M60). Packaging: chart in `release.yml` (archive `qafas-chart-<v>.tgz` and OCI push), `ci.yml` lint, `e2e.yml` job `kubernetes` on kind (lead changed it to kind's default CNI), `make chart`, release-please bumps `Chart.yaml`. Workflows cannot be run from here.
  - Running: two validators (stop/start + templates: Fable; preview fix: Opus).
  - Open decisions for the user: the build namespace is Pod Security `privileged`, so a compromised worker with builds enabled can run a privileged pod (builds are off by default); all previews share one origin.
- 2026-12-30 20:25 GST: two more validators reported.
  - **Preview fix (Opus):** the split holds for a fresh browser. Sent back: a service worker planted before the upgrade keeps controlling the dashboard (answer the worker script request on the main port with a self-unregistering script); drop `Authorization` in the preview proxy; `SBX_PREVIEW_URL` checks; `Secure` cookie under https; strip `Alt-Svc`/`Accept-CH`; parallel shutdown; dashboard: encode ids in API paths, append the preview token to Open/Copy URL. Documented limits: all previews share one origin (one sandbox's page can reach another's preview in the same browser); behind a TLS-terminating proxy `SBX_PREVIEW_URL` is required.
  - **Stop/start and templates (Fable):** no escape, no path onto another sandbox's claim. Sent back: a pod that ends deletes its claim (make it `stopped` instead, and adopt `ready` records with a claim after a crash); templates run by mutable tag (pin the digest the verification pod resolved); HMAC on the claim annotation; an image `ENV` can switch off the agent's seccomp (`SBX_NO_SECCOMP`; also podman): the daemon sets those variables itself; init script fails on a file or dangling link at `/home/agent`; 409 on the claim drops a hold; image `VOLUME` gives an unmetered writable mount (fail the template); `base` sandboxes start on the current base image; wording.
  - Lead: optional `build.admissionPolicy` (ValidatingAdmissionPolicy, cluster-scoped, off by default). Live on Rancher Desktop: privileged, root, no security context, hostPath, hostNetwork, hostPID, added capabilities and a service account token volume are all denied in the build namespace; the BuildKit pod shape is allowed; a real Dockerfile build passed under it in 20 s.
  - Noted for the user, older than this work and unchanged: idle auto-stop (30 min) does not see a long-running exec; a wake is not checked against declared capacity.
- 2026-12-30 21:40 GST: **final images `dev7` on both clusters; every fix from the last review round run live.**
  - Dead pod: `kubectl delete pod` under a running sandbox → `stopped` (reason `died`) in 4 s, claim Bound, exec revives it with its file. Worker force-killed → back in 24 s, the sandbox is `stopped` (reason `daemon_restart`), claim kept, exec revives it. Home replaced by a link to `/etc`, stop, exec → a fresh directory, `/etc` untouched. Claim annotation changed while stopped → wake refused ("its qafas.dev/pod annotation was changed, or written with another worker token"), no pod, claim kept.
  - Templates: `VOLUME /data` → error naming `/data`; `ENV SBX_NO_SECCOMP=1 TMPDIR=/evil HTTPS_PROXY=… SBX_SCRATCH=…` → the daemon's values win, a `mount` call dies with "Bad system call" and raises `seccomp.violation`; registry-built template runs as `localhost:30500/qafas/pin@sha256:…`; Docker Hub `python:3.12-slim` runs as `python@sha256:…`, also after stop/start.
  - Found: with five test templates the 8 GB node ran out of memory ("Insufficient memory"): each recently used template keeps a warm pod that reserves 2 GiB. Documented in the deployment guide (sizing) with the existing `no node can take it` row. `helm upgrade --reuse-values` fails on a chart with new values; docs now say `--reset-then-reuse-values`.
  - `tests/escape.mjs` through the control plane on `dev7`: home and east, all contained and alerted. Dashboard in a browser on `dev7`: sandbox on east, Preview tab → Create → Open URL opens `localhost:30781/…` and shows the page from the pod.
  - Linux tests in a `rust:1.89` container: agent-core, guest-agent (incl. `agent_token`), proto, qafas 260 passed, 0 failed. Java SDK in a Maven container: 33 tests passed.
  - Polish left for the dashboard: the sandbox detail page still says "Runtime: Docker container" on a Kubernetes host.
  - Running: comment trim of the branch (Sonnet). Then the commits.
- 2026-12-30 22:20 GST: comment trim of the branch (222 added comment lines removed, 227 rewritten, no code change by a comment-stripped comparison). Dashboard: "Kubernetes pod" on every page that shows one sandbox or host. Final images `dev8` on both clusters: `sbx run --host home|east` with upload and egress, stop/start, templates, escape battery on home: all pass.
  - **Open decisions for the owner:** (1) previews moved to their own port 7801: a breaking change for an install that exposes only 7800; (2) all previews share one origin (a hostname per sandbox would isolate them); (3) `build.admissionPolicy` is off by default because it is cluster-scoped, and without it a compromised worker with builds enabled can run a privileged pod; (4) idle auto-stop does not see a long-running exec, and a wake is not checked against capacity (both older than this work); (5) on a host whose resolver answers `::` for AAAA the proxy refuses allowed names (seen with Cloudflare WARP; a product fix would be to ignore unspecified addresses); (6) warm pods reserve real memory on Kubernetes (2 GiB each).
- 2026-12-31: pull request #18 open; CI green at `4f8734e` after `fix(guest): serve vsock only in a microVM` (GitHub runners have `/dev/vsock`; the agent then bound no TCP port). Both test clusters updated to images `dev9`; smoke and escape battery pass on both.
- 2026-12-31, quality round 1 (three fresh reviewers; six builders):
  - **Docs reviewer (Sonnet):** every documented helm command renders; 16 wrong or missing statements and three incomplete operator journeys (first sandbox, second cluster, upgrade and rollback). Sent to the docs builder, with `controlplane.extraEnv` for the chart and a loopback warning in the Add cluster dialog.
  - **Security reviewer (Opus), whole system:** no escape. To fix: API-key limits and capacity bypassed by parallel creates and by a client hang-up (also in `main`); worker cannot restart on CSI storage once a credential route exists (`fsGroup` loosens `ca.key`; fixed in the chart: `fsGroupChangePolicy: OnRootMismatch`); any 401/403 for a minute made a joined worker delete sandboxes and claims (new rule: only on `410 host removed`, a tombstone on the control plane); `max_ttl_secs` not a cap; unbounded request bodies; TS SDK tar validation skipped by a non-octal size; build policy allowed probe hosts and lifecycle hooks (fixed and tested live: denied); API keys learn topology from errors; wake check missing on the relay; unknown proxy peers on Kubernetes (SNAT) now refused. The design for ignoring `::` DNS answers was judged safe.
  - Control plane: specific errors for a named host; wake checked against capacity.
  - In progress: daemon (idle auto-stop while work runs, `::` answers, 410 rule, unknown peers), control plane (reservation before create, limits, tombstone), clients (tar validation in five SDKs), docs, `tests/acceptance.mjs`, production-readiness review (Fable).
  - **Production-readiness reviewer (Fable):** tunnel, proxy, build Jobs, shutdown and pool refill judged sound. To fix: a guest call without a deadline stalls the reaper for the whole host; the control plane slows with every sandbox ever created (no index, destroyed rows never swept: 232 ms per heartbeat at 2M rows); a start-up scan of all events; replayed events of joined hosts dropped after an outage; a pod stuck on a dead node blocks a wake; worker calls to the control plane without a timeout; silent worker when it cannot connect, no tunnel metrics, no version or clock-skew signal; a lost join reply burns the host id; a full state volume loses records; two workers with one host id.
  - Control plane, done and tested: reservation before create (the reviewer's parallel attack now gives 1 success and 9 refusals; hang-up keeps the owner; a lost reply is adopted from the heartbeat), `max_ttl_secs` is a cap, body limits (413), wake check on the relay, generic errors for API keys, `410 host removed` tombstone, indexes and batched sweeps (heartbeat 223 → 13.5 ms at 2M rows; the event retention delete blocked other queries 42.5 s, now 326 ms), one-time repair at start, restamp instead of drop for late events, `Host.version`, `Host.clock_skew_secs`, `Host.tunnel_streams`, new metrics, repeatable join, clearer 409/503 texts.
  - Chart, done and tested live: `fsGroupChangePolicy` on both workloads, start-up probe and default requests, control plane volume 20Gi for new installs (an existing claim keeps its size: a live upgrade failed without that), fractional CPUs, `tunnelIdle` check, `controlplane.extraEnv`, lease permission, build policy refuses probe hosts and lifecycle hooks, chart job permissions.
  - Clients, done and tested live on both clusters: tar validation in five SDKs (whole archive checked before the first write); pulls work for real trees (long paths, contained links; links that point outside are skipped and reported); pulls never write git hooks or git config; uploads keep empty directories; new `sbx pull`, `sbx run --pull`, `sbx shell --pull`. Java SDK compiled and tested in a Maven container (35 tests).
  - Dashboard: version and clock chips, "not connected" for a host with heartbeats and no stream, pending states, server error texts shown, Processes tab no longer wakes a stopped sandbox, loopback warning in Add cluster.
  - `tests/acceptance.mjs` (new): first live run on both clusters 18 ok, 1 failed, 2 skipped in 190 s. It found: the events WebSocket never notices a client that closed (subscriber and tunnel stream leak, also in `main`); on kind the kubelet kills the whole pod on a memory overrun (`memory.oom.group=1`): bare 502, no alert. Both with the daemon builder.
  - Still in progress: the daemon batch (idle stop while work runs, `::` answers, 410 rule, unknown peers, guest deadlines, stuck pods, timeouts to the control plane, tunnel metrics and readiness, join retry, durable records, API backoff, lease, event stream close, OOM reporting).
- 2026-12-31, quality round 1, live results on images `dev11` (both clusters; the daemon batch included):
  - `tests/acceptance.mjs --templates`: **25 ok, 0 failed** in 178 s on `home` and `east` (event streams close in 1 ms and the 21st stream still delivers; on kind a memory overrun stops the pod with the reason, an alert and its files kept; templates on kind for the first time; an API key limited to 1 holds under 5 parallel creates). Before the fixes the same script failed 4 checks.
  - Idle timer: with `auto_stop_secs: 20` a 50 s exec through the tunnel finished, and the sandbox stopped 27 s after it ended.
  - `::` DNS answers: the CoreDNS workaround was removed from `home`; under WARP `example.com` and `github.com` answer 200, `google.com` 403, `git ls-remote` works. The Podman tier on the Mac also passes egress without the DNS forwarder.
  - Lease: a second worker with the same host id (StatefulSet scaled to 2) waits, not ready, logs who holds the lease, and changes nothing; the sandbox of the first keeps working.
  - Removal: `DELETE` of `east` → 410 answers → sandboxes destroyed after 71 s; re-added with a new token by `helm upgrade` in 9 s.
  - New-control-plane-with-old-workers (version skew): hosts stayed connected, 20 of 25 acceptance checks passed, the 3 failures were the worker-side bugs.
  - Escape battery: all contained and alerted on `home`, `east`, and on this Mac for native, vm/podman direct and through the control plane. Acceptance on the Podman tier: 13 ok in 7 s. SIGTERM leaves no container.
  - Suites on macOS: Rust 398, Go (10 packages, race), web, pi, TS SDK 37, Python 36, Go SDK, chart: all pass. Java in a Maven container: 35 pass.
  - Not run live (unit tests only): a pod on a dead node; a 401/403 storm from a proxy; a full state volume; a 2M-row database (measured in a scratch program by the builder).
  - A leftover Python process holds port 17801 on this Mac (a builder's test stand-in from 13:05 GST); left alone.
- 2026-12-31, quality round 1 committed (`461ed7a` … `03476fb`, six signed commits) and pushed; CI green on all four checks.
- 2027-01-02, quality round 2 (two fresh reviewers on the round-1 diff only):
  - **Control plane, clients, chart, tests (Opus):** no escape, no cross-key access. Found and fixed: a pull overwrote local files that were never uploaded (`.env`): now kept and reported, `--overwrite-ignored` to replace; pi destroyed the sandbox after a failed pull; `.git` protection is now an allow-list (a planted `rebase-merge/git-rebase-todo` ran on `git rebase --continue`); hard links only to files of the same extraction; `sbx pull` streams with `--max-size` and replaces files atomically; a lost create reply locked a key for 20 minutes (`HostRegister.boot_id` frees it); `request_id` makes a create repeatable (the SDKs send it and retry a 504); API keys get the worker's 4xx text again, `409 no host is large enough` versus `503 no room`; token check before the wake check; key usage totals survive retention; one control plane per database (lock file); the build policy covers debug containers (tested live: denied).
  - **Daemon (Fable):** Lease, 410 rule, durable records, forced delete, backoff and proxy filters judged sound. Reproduced and fixed: a client hang-up during `died()` left a Ready sandbox with no pod (state changes now run detached; also delete, lifecycle and template paths); the event stream closed a reading client after a backlog; `SBX_MAX_HOLD_SECS` (12 h) caps how long work can hold the idle timer; `why_gone` shared; flusher memory bounded; 409 after a retried POST checked; the 410 must carry the control plane's body; corrupt records moved aside.
  - `tests/acceptance.mjs`: 27 checks with `request_id`, late-sandbox cleanup, honest skips, a `pull` check and coverage lines.
  - Live on images `dev12`/`dev13`: hang-up during a delete → pod and claim gone; hang-up during an OOM exec on kind → `stopped`, wakes with its file. Acceptance 26 of 27: it caught a regression of this round (the relay replaced the worker's "ran out of memory" text); fixed, then the check passed.
  - **Found live after the Mac changed networks:** the resolver now times out on AAAA queries while A answers; the proxy (one lookup for both families, musl) then refuses every allowed name with `dns resolution failed` on `home`; `east` still has the CoreDNS no-AAAA workaround and passes. With the daemon builder: resolve the two families separately, succeed when one answers.
  - DNS fixed: the proxy and the worker's own clients resolve A and AAAA separately and succeed when one answers. Live on images `dev14` with NO CoreDNS workaround on either cluster (removed from `east` too), on a network whose resolver times out on AAAA: allowed names answer in under 1 s, blocked ones are refused in 6 to 9 ms.
  - Final live state of round 2: `tests/acceptance.mjs --templates` 27 ok, 0 failed on `home` and `east`; escape battery all contained on both; Podman tier acceptance 13 ok (4 skips that do not apply), escape battery clean on native, vm direct and vm through the control plane; SIGTERM leaves no container. Suites: Rust 417 on macOS and 304 daemon tests in a Linux container, Go race, web, pi, TS 41, Python 39, Go SDK, Java 37 in Maven.
  - An earlier acceptance run in this round reported a create timeout: the Mac slept during it (the run spanned two days); the re-run passed.
