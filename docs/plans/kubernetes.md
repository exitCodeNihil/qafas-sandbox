# Kubernetes for Qafas: a pod per sandbox, across many clusters

## Status and how to resume

- **2026-12-30: building started** on branch `feat/kubernetes` (local commits, no push, no ticket). Based on `main` at `27cd388`, release v0.3.2.
- To resume, tell Claude: *"Read docs/plans/kubernetes.md and continue."* The progress log at the end of this file says what is done and what is next.
- Changes to the plan made at build time are in "Build contract" below. Where it differs from "Design", the build contract wins.
- Permissions given on 2026-12-30: Claude may change Rancher Desktop and one throwaway kind cluster; no other context.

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
- Containers (init and main): `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, drop `ALL`, requests = limits.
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
