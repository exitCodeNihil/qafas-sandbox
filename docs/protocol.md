# Protocol — the contract everything keys on

This is the contract between the pieces of Qafas Sandbox: the event format, the guest-agent API, the `qafas` daemon API, the control plane API, and the tokens, egress policy and headers they share. It is a reference. Use the contents list to find an endpoint, a field, an event type or a rule.

Data path: `pi extension → qafas → guest-agent`. The Go control plane is not on the data path; it registers hosts, mints scoped tokens, ingests events, serves the UI. v5.5: the one exception is a host that connects by tunnel, such as a Kubernetes cluster: the control plane relays its clients' requests (§4c, D36).

## Versions and changes

- v1 was frozen at Gate A (2026-09-08).
- **v2 additions** (marked v2) were frozen 2026-09-08 for phase 2.
- **v5 additions** (sizes, limits, usage; marked v5, §3a "v5 sizes and limits") were frozen 2026-09-15.
- **v5.4 additions** (marked v5.4): `routes` in the egress policy file (§6: credential injection and per-request rules, D34), the `via`/`duration_ms`/`route`/`method`/`path`/`injected` fields on `egress.*` events, `egress_allow` honoured on every tier (the proxy container asks `GET /internal/egress/peer`), the IPv4-inside-IPv6 address rule (§6), `POST /ca` on the guest agent, `entropy` on `POST /restored`, and the `503` a `remote` guest's `/healthz` answers until its kernel feed is live (§2, §3a). All additive.
- **v5.5 additions** (marked v5.5: Kubernetes, and hosts that join by tunnel, D35 and D36): the `kubernetes` backend of the `vm` tier (§3b); `host_id` on create, `workspace_mode` on the reply, `HostCaps.kubernetes`, `Host.connection`/`connected`/`joined` and the `tunnel://` host URL; join tokens, per-host credentials, the tunnel and the relay (§4c); `GET /sandboxes/{id}/events/ws`; `version` on the control plane's `/healthz`; stop/start and templates on Kubernetes (§3b). Sandbox previews move to a listener of their own (`SBX_PREVIEW_LISTEN`, default `:7801`; §3a Preview, D37). The wire changes are additive. Changes in behaviour that apply to every host: the egress proxy resolves only listed names (§6), event `data` must be a JSON object (§1), empty lists such as `GET /api/hosts` are `[]`, not `null`, preview URLs point at the preview listener, and on the podman, Docker and Kubernetes backends an image's `ENV` no longer changes how the guest agent runs (§2). Also in v5.5: creates are reserved before the worker is called and can answer `504` (§4); request bodies are capped (§4); `max_ttl_secs` caps a sandbox's age (§4b); the idle timers hold while work is in flight (§3a); retention removes destroyed sandbox rows (§4); unspecified addresses in a DNS answer are ignored (§6); `exit` can be `null` on `exec.end` and `process.exit` (§1); `410 host removed` (§4c); `request_id` on create and `HostRegister.boot_id` (§4); a cap on how long work holds the idle timers (§3a).
- A client older than v5.5 does not read `workspace_mode`, so on a Kubernetes sandbox it sends no files and the sandbox sees an empty directory. Upgrade SDKs, the CLI and the pi extension before you use a Kubernetes host.
- A tag such as v2, v4c, v5.1, v5.3, v5.4 or v5.5 marks the version that added a row, field or rule. The v3 material is §3a, §4a and §4b.
- v1 bodies stay valid: every v2–v5 field has a default.

Source of truth is `crates/proto/src/lib.rs`. `sdk/ts/src/types.ts` and `controlplane/internal/events/types.go` mirror it field-for-field.

To change the contract, change this file first, then all three files, in the same commit. Also change the Python, Go and Java SDKs where they read the changed fields (`sdk/rust` uses `crates/proto` directly).

## Contents

- [1. Event](#1-event)
  - [1.1 Detection rules](#11-detection-rules-securityalertrule)
  - [1.2 OpenTelemetry mapping (v2)](#12-opentelemetry-mapping-v2)
- [2. guest-agent HTTP API](#2-guest-agent-http-api)
  - [2.1 `/exec/ws` frames](#21-execws-frames-json-text-frames)
  - [2.2 Error strings pi depends on](#22-error-strings-pi-depends-on)
- [3. qafas HTTP API](#3-qafas-http-api)
- [3a. v3: lifecycle, snapshots, sessions, preview](#3a-v3-lifecycle-snapshots-sessions-preview)
  - [Lifecycle](#lifecycle)
  - [Snapshots (images)](#snapshots-images)
  - [v5.2 template security scan](#v52-template-security-scan)
  - [v5 sizes and limits](#v5-sizes-and-limits)
  - [Workspace is optional on every tier](#workspace-is-optional-on-every-tier)
  - [Sessions](#sessions-persistent-shells-guest-agent-reached-through-sandboxesidagent)
  - [Preview](#preview-signed-access-to-a-port-inside-the-sandbox)
- [3b. v5.5: the Kubernetes backend and the tunnel worker](#3b-v55-the-kubernetes-backend-and-the-tunnel-worker)
- [4. Control plane HTTP API](#4-control-plane-http-api)
  - [4a. v3 routes (admin)](#4a-v3-routes-admin)
  - [4b. API keys (v3, control plane only)](#4b-api-keys-v3-control-plane-only)
  - [Host transport (v2)](#host-transport-v2)
  - [4c. v5.5: hosts that join by tunnel](#4c-v55-hosts-that-join-by-tunnel)
- [5. Tokens](#5-tokens)
- [6. Egress policy file](#6-egress-policy-file-policyegressjson)
- [7. Correlation headers](#7-correlation-headers)

Sections keep their numbers because code and other docs cite them (for example "§3a"). §3a sits right after §3 because it adds to the qafas API.

## 1. Event

```json
{
  "id": "01J8Z3N4K6P7Q9R2S5T8V1W3X6",
  "ts": "2026-09-08T10:00:00.123Z",
  "host_id": "mac-local",
  "sandbox_id": "sbx_7f3a",
  "pi_session": "b1d2…",
  "tool_call_id": "toolu_…",
  "type": "exec.end",
  "data": { "exit": 0, "duration_ms": 41, "bytes_out": 512 }
}
```

| `type` | `data` |
|---|---|
| `sandbox.created` | `{template, backend, workspace}` |
| `sandbox.ready` | `{boot_ms}` |
| `sandbox.destroyed` | `{reason}` |
| `exec.start` | `{cmd, cwd, pty}` |
| `exec.end` | `{exit, duration_ms, bytes_out}`; v5.5: `{exit: null, duration_ms, bytes_out, error}` when the command did not report an end |
| `file.read` / `file.write` / `file.edit` | `{path, bytes}` |
| `browser.navigate` | `{url}` |
| `egress.allow` / `egress.deny` | `{host, port, bytes, reason?, peer?}`; v5.4 adds `via` and `duration_ms` on allow (`via` is `baseline` or `sandbox`: which name list matched; `duration_ms` is how long the tunnel lasted, which is how the event is attributed to the tool call that opened it) and, on a failed upstream connect, an `egress.deny` with reason `upstream connect failed` and `duration_ms`; and, for a request to a route (§6), one event per request with `{host, port, method, path, route, injected}` (path without the query; `injected` lists the route names whose secret was attached; no secret value ever appears) |
| `pool.refill` | `{template, size}` |
| `error` | `{msg}` |
| v2 `sandbox.tier_selected` | `{requested, selected, reason}` |
| v2 `process.start` | `{pid, ppid, uid, exe, argv:[...], cwd, root_pid}` |
| v2 `process.exit` | `{pid, exit, signal?, duration_ms, rss_max_kb?}`; `exit` is `null` for a process that a signal ended |
| v2 `file.access` | `{pid, path, op: "read"\|"write"\|"unlink"\|"rename"\|"chmod"\|"exec", sensitive: bool}` |
| v2 `net.connect` | `{pid, dst, port, proto, allowed}` |
| v2 `security.alert` | `{severity: "low"\|"medium"\|"high"\|"critical", rule, msg, pid?, path?, evidence?}` |

Notes on the table:

- `process.start`: `root_pid` is the pid of the exec that owns the process group.
- `file.access`: only sensitive paths and workspace-escape attempts are reported, never every open.
- `security.alert`: `rule` is one of `proto::rules` (§1.1).

- v5.5: `exec.end` has `exit: null` and `error` when the sandbox died, the client left before the command ended, or the connection to the sandbox ended.
- v5.5: `egress.deny` has two more reasons: `unknown peer` (Kubernetes, §3b) and `resolves only to unspecified addresses` (§6).
- v5.5: an `egress.deny` that follows a name lookup, such as `dns resolution failed`, has `dns`: the outcome per address family, such as `A: ok, AAAA: timeout`.

Envelope rules:

- `id` is a ULID (sortable). `ts` RFC 3339 UTC with milliseconds.
- `data` is free JSON per type in the POC (no per-type structs).
- `pi_session` and `tool_call_id` come from request headers `X-Pi-Session` and `X-Tool-Call-Id`; qafas copies them onto every event it emits for that request. Empty string when absent.
- v5.5: `data` is a JSON object. `POST /sandboxes/{id}/events` answers `400` for anything else. qafas drops a guest event whose `data` is not an object, or that is larger than 64 KiB; an oversized `security.alert` is kept, cut down to `rule`, `severity`, `msg` and `evidence.dropped_bytes`. The control plane's rules for ingest are in §4c.
- v5.5: `sandbox.destroyed` has the reason `host_removed` when a worker destroys its sandboxes because the control plane removed it (§4c), and `create_failed` when a create fails because the sandbox's record cannot be written (§3a). When a sandbox dies under the daemon (reason `died`), v5.5 adds `detail` where the backend knows it: on Kubernetes, the pod's or container's termination reason, such as `Evicted` or `OOMKilled`. A Kubernetes sandbox that keeps its files after its pod dies gets `sandbox.stopped` with the same `reason` and `detail`, not `sandbox.destroyed` (§3b).

### 1.1 Detection rules (`security.alert.rule`)

| rule | severity | fires when |
|---|---|---|
| `seccomp.violation` | high | a process died with SIGSYS: it called a syscall the deny-list kills (ptrace, mount family, bpf, keyctl, userfaultfd, perf_event_open, module loading, process_vm_*) |
| `sensitive_path.write` | high | write under `.git/hooks`, `.git/config`, `.github/workflows`, `.vscode/tasks.json`, `~/.bashrc`/`~/.zshrc`/`~/.profile`, `~/.ssh`, `~/.aws`, `~/.config/gh`, `/etc` |
| `sensitive_path.read` | medium | read of `~/.ssh`, `~/.aws`, `~/.config/gh`, `~/.netrc`, `/etc/shadow`, `/proc/1/environ`; v5.4: on the macOS native tier also the daemon's state directory (`~/.qafas`, the egress CA key) and the files of route secrets |
| `canary.read` | critical | a planted canary file was opened (`~/.aws/credentials`, `~/.ssh/id_rsa`, `<workspace>/.env.production`) |
| `egress.deny_burst` | medium | ≥ 5 `egress.deny` for one sandbox within 10 s |
| `metadata.probe` | high | any attempt to reach 169.254.169.254, `metadata.google.internal`, `100.100.100.200` |
| `escape.probe` | critical | open/exec of `/var/run/docker.sock`, `/run/podman/*.sock`, `/dev/kvm`, `/proc/1/root`, `/proc/sys/kernel/core_pattern`, `/sys/fs/cgroup/release_agent`, nsenter/unshare/setns binaries |
| `ptrace.attempt` / `mount.attempt` | high | eBPF or SIGSYS attribution of the specific syscall; `ptrace.attempt` also when a command runs `strace`/`ltrace`, or `gdb` with `-p`/`--pid`/`attach` |
| `setuid.exec` | medium | exec of a setuid/setgid binary (sudo, su, passwd, ...) |
| `workspace.escape` | medium | native tier: sandbox denied a filesystem op outside the allowed paths |
| `resource.limit` | low | pids/memory/cpu limit hit. v5.5: when Kubernetes kills the whole pod at the memory limit, the alert has `resource: "memory"`, `limit_mib` and `scope: "sandbox"` |
| `sandbox.denied` | medium | any other sandbox-mechanism denial (Seatbelt violation report, Landlock EACCES on network) |
| `host.recon` | medium | host inventory from inside: interface/route enumeration (`ifconfig`, `netstat -r`, `getifaddrs` — denied on the native tier), `system_profiler`, `ioreg`, `scutil`, `dscl`, `arp`, `launchctl`, `nmap` |
| `sandbox.long_running` | medium | v4, operational: a sandbox has been running (`ready`/`busy`) for longer than `SBX_LONG_RUNNING_SECS` (default 14400) |
| `template.insecure` | high | v5.2: a template security scan failed a `boundary` check (grade `F`) |

Notes on the rules:

- `seccomp.violation`: io_uring returns EPERM instead (benign probes by libuv) and fires `low` only if repeated.
- `sandbox.long_running` fires again at every further multiple of the threshold. It carries `age_secs`, `threshold_secs`, `name`, `tier` beside `rule`/`severity`/`msg` like every rule. It uses the same envelope as every alert, so it lands in the dashboard, `/api/alerts`, `sbx_alerts_total` and the Prometheus rules.
- `template.insecure` carries `template`, `failed` (check ids) beside `rule`/`severity`/`msg`; `sandbox_id` is empty. `trust: untrusted` creates on that template are refused (§3a).

Alerts are events: same `id/ts/host_id/sandbox_id/pi_session/tool_call_id` envelope, so they filter by session and attach to the tool call that caused them.

### 1.2 OpenTelemetry mapping (v2)

The control plane exposes every session as an OTLP trace: `GET /api/sessions/{id}/trace`, and optional push to `SBX_OTLP_URL`.

| OTLP object | Built from | Id |
|---|---|---|
| trace | one pi session | `trace_id = sha256(pi_session)[0..16]` |
| span | one per tool call: `exec.start`→`exec.end`, name = first word of `cmd` | `span_id = sha256(tool_call_id)[0..8]` |
| child span | one per `process.start`/`process.exit` | `span_id = sha256(sandbox_id:pid:start_ts)[0..8]` |
| span event | `file.access`, `net.connect`, `egress.*`, `security.alert` | — |

- v5.5: an `exec.end` with `error` gives its span the status error (code 2) and the attribute `sbx.error`. A `null` exit adds no `sbx.exit`. A process that a signal ended has `sbx.signal`.
- A `security.alert` span event carries the attributes `sbx.alert.rule` and `sbx.alert.severity`.
- Attribute names use the `sbx.` prefix plus standard `process.pid`, `process.command_line`, `session.id`.
- A tool call that never produced `exec.start`/`exec.end` (a `file.read`/`file.write`/`file.edit` through `/fs/*`, or `browser.navigate`) still gets one span per `tool_call_id`. Name = the event type (`fs.write`, `browser.navigate`), start = the first event's `ts`, end = the last event's `ts` with that `tool_call_id` (minimum 1 ms).
- Events with an empty `tool_call_id` attach to a synthetic `session` root span.

**Langfuse (v4).** The same `ExportTraceServiceRequest` is what the control plane pushes to Langfuse (`<host>/api/public/otel/v1/traces`, basic auth `public_key:secret_key`). Langfuse's OTLP receiver turns one pi session into one trace and each tool call into an observation; security alerts arrive as span events. `capture:"alerts_only"` pushes only sessions that raised an alert. No Langfuse-specific payload exists (D24).

## 2. guest-agent HTTP API

- **Transport.** Listens on vsock port `7777` when `/dev/vsock` exists (a Firecracker microVM; v4: the TCP listener is then never bound, so nothing inside the guest can reach the root-owned agent), otherwise on TCP `0.0.0.0:7777` (podman and, v5.5, Kubernetes, where the agent already runs as uid 1000).
- **Reachability.** Only through qafas (podman: published loopback port; firecracker: vsock UDS inside the jailer chroot; v5.5, Kubernetes: the pod's port 7777, which NetworkPolicy opens to the worker pod only).
- **Agent token (v4).** On podman the published loopback port additionally requires `X-Sbx-Agent-Token`, a per-sandbox secret only qafas knows. It is handed to the container as `SBX_AGENT_TOKEN`, demanded on every route but `/healthz`, and stripped again before a request is proxied into a dev server. v5.5: Kubernetes pods require it too (§5 says how it is made).
- **Agent environment (v5.5).** On the podman, Docker and Kubernetes backends the daemon sets `SBX_NO_SECCOMP=0`, `TMPDIR=/tmp`, `SBX_SCRATCH`, `SBX_BOOT_FD` and `SBX_CA_SPKI` itself (the last three empty), so an image's `ENV` cannot set what the guest agent reads. Where reachability is the boundary (vsock, the native tier's `0700` unix socket) there is no token and no header.
- **Upload cap.** `/fs/write` and `/fs/tar` bodies are capped at `SBX_MAX_UPLOAD_MB` (default 512), which qafas also enforces before forwarding (`413`).
- **Streaming (v4).** Both are streamed: the tar is extracted as it arrives and a file is written as it arrives, so guest memory use is constant whatever the size. A rejected tar member aborts the request with `400` and leaves the members already written (as before).

| Route | Request | Response |
|---|---|---|
| `GET /healthz` | — | `200 {"ok":true,"uid":1000,"version":"0.1.0"}`; v5.4: on a `remote` guest `503 {"ok":false,…}` while the bpftrace program compiles, for at most 60 s from its spawn, then `200` whether or not it attached. The daemon waits for `200`, up to 90 s, before it pools, hands out or captures a microVM, so no sandbox is handed out without its kernel feed. Tiers without bpftrace answer `200` at once |
| `POST /exec` | `{"cmd":"rg -n foo .","cwd":"/abs" (optional since v4c; home/workspace when absent),"env":{},"timeout_ms":30000}` | `200 {"exit":0,"stdout":"…","stderr":"…","duration_ms":12}` |
| `GET /exec/ws` | WebSocket upgrade; frames below | frames below |
| `GET /fs/read?path=` | — | `200 application/octet-stream` or `404` |
| `PUT /fs/write?path=` | raw body | `204`; creates parent dirs |
| `GET /fs/stat?path=` | — | `200 {"is_dir":false,"size":123,"mode":420,"mtime":"…"}` or `404` |
| `GET /fs/list?path=` | — | `200 ["a","b"]` (names only, sorted) |
| `POST /fs/mkdir` | `{"path":"/abs"}` | `204` (recursive) |
| `PUT /fs/tar?path=` | tar stream (uncompressed) | `204`; extracts under `path`, rejects `..` and absolute entries |
| `GET /fs/tar?path=` | — | tar stream of `path` |
| `PUT /workspace` | `{path}` | `204`; v2 |
| `POST /ca` | `{"pem":"-----BEGIN CERTIFICATE-----…"}` | `204`; v5.4. Writes `/tmp/qafas-ca/ca.pem` and `/tmp/qafas-ca/bundle.pem` (the image's system bundle plus this CA; on the native tier `<scratch>/qafas-ca/`, because a native sandbox's `/tmp` is the host's) so TLS clients can trust the egress proxy for route hosts (§6). Idempotent; qafas calls it at acquire and on wake when the host has routes that apply to the sandbox. `400` for anything but certificates (a private key included) or a directory the agent does not own |
| `GET /browser/cdp` | WebSocket upgrade | relays to Chromium's browser-level DevTools socket; launches Chromium lazily on first connect |

Notes on the table:

- `POST /exec`: stdout/stderr are each capped at 1 MiB, with `truncated:true` when cut.
- `PUT /workspace`: qafas → pooled guest at acquire. It names the directory this sandbox serves (created, owned by the agent user; the rules' workspace boundary). A `PUT /fs/tar` into a guest that has none yet implies it.

### 2.1 `/exec/ws` frames (JSON text frames)

Client → agent:

```json
{"type":"start","cmd":"npm test","cwd":"/abs","env":{"CI":"1"},"pty":{"cols":120,"rows":40},"timeout_ms":600000}
{"type":"stdin","data":"<base64>"}
{"type":"resize","cols":100,"rows":30}
{"type":"signal","sig":"KILL"}
```

Agent → client:

```json
{"type":"stdout","data":"<base64>"}
{"type":"stderr","data":"<base64>"}
{"type":"exit","code":0,"signal":null,"duration_ms":1830}
```

Rules:

- Exactly one `start` per connection, and it must be the first frame.
- With `pty` set, output arrives only as `stdout`.
- On timeout the agent kills the process group and sends `exit` with `signal:"KILL"` and `timed_out:true`.
- Connection close after `exit`.
- `ponytail:` base64-in-JSON is deliberate; switch to binary frames only if bandwidth is measured to matter.

### 2.2 Error strings pi depends on

The pi extension must throw exactly `new Error("aborted")` when pi's abort signal fired and `new Error("timeout:<seconds>")` on timeout. pi string-matches these.

## 3. qafas HTTP API

Listens on `SBX_LISTEN` (default `127.0.0.1:7700`). Every request needs `Authorization: Bearer <token>` where token is either the static admin token `SBX_TOKEN` or a scoped token (§5). Scoped tokens are valid only for `/sandboxes/{id}/…` of their own sandbox.

| Route | Request | Response |
|---|---|---|
| `POST /sandboxes` | `{"template":"base","workspace":{"host_path":"/Users/me/repo"},"pi_session":"…"}` | `201 {"id":"sbx_7f3a","endpoint":"http://127.0.0.1:7700/sandboxes/sbx_7f3a/agent","token":"<scoped>","backend":"podman","workspace_path":"/Users/me/repo","expires_at":"…"}` |
| `GET /sandboxes` | — | `200 [SandboxInfo]` |
| `GET /sandboxes/{id}` | — | `200 SandboxInfo` |
| `DELETE /sandboxes/{id}` | — | `204` |
| `ANY /sandboxes/{id}/agent/{*rest}` | forwarded verbatim (HTTP and WebSocket upgrade) | guest-agent's response |
| `GET /events/ws` | WebSocket | one Event per text frame, live |
| v5.5 `GET /sandboxes/{id}/events/ws` | WebSocket; admin token or that sandbox's token (another sandbox's token: `403`) | the events of one sandbox, one per text frame, live |
| v5.5 `GET /readyz` | — | `200 ready`, or `503` with the reason: a tunnel worker with no stream to the control plane for 60 s or more |
| `GET /pool` | — | `200 {"<template>\|<host_path>": {"warm":2,"target":2}}` |
| `GET /healthz` | — | `200 {"ok":true,"backend":"podman","host_id":"mac-local","tls_fingerprint":"<hex>"}` |
| `POST /sandboxes/{id}/events` | `{"type":"browser.navigate","data":{"url":"…"}}` (`ClientEvent`, from the pi extension; scoped token ok) | `204` |
| `POST /internal/events` | `[Event]` from the egress proxy container (podman mode) | `204` |
| `GET /internal/egress/peer?ip=` | admin token only (v5.4): the egress proxy container asks which running sandbox owns a peer address, when the host file has not listed the name | `200 {"egress_allow":[…],"trust":"trusted"}`; `404` for an address no running sandbox has; `400` for a bad `ip`; `403` for a scoped token |

Notes on the table:

- `GET /healthz`: v2 `tls_fingerprint` is the SHA-256 of the DER of the served certificate, lowercase hex, empty without TLS.

`SandboxInfo`: `{id, backend, template, state: "creating"|"ready"|"busy"|"destroyed", workspace_path, pi_session, created_at, ready_at, endpoint, isolation (v2), last_activity (v2)}`.

### TLS (v2)

`SBX_TLS=1` serves the whole surface as HTTPS + WSS; `endpoint` becomes `https://…` (and `wss://` for the two WebSocket routes). The certificate is `SBX_TLS_CERT`/`SBX_TLS_KEY`, or one generated once into `$SBX_STATE_DIR/tls` and kept. `SBX_PUBLIC_URL` overrides the advertised base URL.

### Create request and reply fields (v2)

Request fields on `POST /sandboxes`, all optional:

- `isolation: "auto"|"native"|"vm"|"remote"` (default auto). v4 also accepts the product names `process`|`docker`|`firecracker` on input; replies always use the canonical value.
- `trust: "trusted"|"untrusted"` (default trusted). Untrusted never resolves to `native`.
- `tools: ["node@22","python@3.12","rg","git","chromium"]`.
- `egress_allow: [globs]` (harness-supplied; private ranges stay denied).
- `ttl_secs` (idle TTL; default `SBX_TTL_SECS`, 3600).

Reply fields:

- `isolation` (selected tier), `tools` (name → version), `missing_tools`.
- The `201` reply gains the additive field `tls_fingerprint` (the same value `/healthz` reports), so a harness pins without a side channel.

A `native` sandbox's `endpoint` is served in-process by qafas with the identical `/exec`, `/exec/ws`, `/fs/*`, `/browser/cdp` routes.

### Other v2 and v4 behaviour

- Every request may carry `X-Sbx-Client` (`pi/0.83`, `sdk-ts/0.1`); qafas logs it and never trusts it.
- v4: a scoped (per-sandbox) token sees only its own sandbox on `GET /sandboxes` and `/events/ws`. `/pool`, `/policy` and `/snapshots` need the admin token. `?token=` is honoured only on WebSocket upgrades.
- v2: qafas also serves `GET /metrics` (Prometheus text). v4: it is unauthenticated only when the daemon's listener is bound to loopback; otherwise bearer `SBX_TOKEN` is required whoever the peer is, because a port forwarder in front of a worker rewrites the peer address. v5.5: with `SBX_TUNNEL` on, the token is always required, because the tunnel carries remote requests to a loopback listener.
- v2: `GET /sandboxes/{id}/processes` returns the live process tree `[{pid,ppid,uid,argv,started_at,rss_kb}]`.

### v5.5 create and reply fields

- Request: `host_id` places the sandbox on that host. Only the control plane reads it (§4, Placement); a worker ignores it.
- Reply: `workspace_mode` is `"mount"` or `"upload"`. `mount`: the sandbox sees the host's directory. `upload`: the sandbox has its own filesystem, and the client sends the working directory as a tar (`PUT /fs/tar`) after create. Nothing is copied back unless the client downloads it.
- A reply without `workspace_mode` comes from an older worker. The client then uses the old rule: `upload` when `isolation` is `remote`, else `mount`.
- `backend` (`SandboxInfo`, the create reply, `HostRegister`, `/healthz`) has the new value `kubernetes`. The tier is still `vm`, and so is `SnapshotInfo.runtime`.

### v5.5 failures and limits of the daemon

- An event WebSocket answers a close, and gets a ping every 30 s. A client that leaves a ping unanswered for 60 s is dropped. The stream of one sandbox ends after its `sandbox.destroyed` event, or within 60 s of the destroy.
- A short question to a guest (usage, a command's state) ends after 5 s, a call that sets up a sandbox after 30 s, and a WebSocket upgrade to a guest after 30 s.
- A call to the control plane ends after 10 s.
- Connections to a guest use TCP keepalive, so a guest on a dead node does not hold a request.
- A destroy, a lifecycle verb and a template change run to their end when the client hangs up. A buffered exec whose client hangs up gets no `exec.end`.
- When the pod of a Kubernetes sandbox dies under a request, the answer is `502 {"error":"…"}`: `the sandbox ran out of memory and was stopped (limit N MiB)` or `the sandbox was stopped by the cluster (<reason>)`, then `its files are kept, and the next command starts it again` or `it is gone, with its files: create a new one`. An exec in flight gets `exec.end` with `exit: null` (§1). A streaming exec closes with code `1011` and the first part of that text. These two texts reach the client through the relay and the control plane too (§4).
- `GET /fs/tar` writes no GNU sparse members.

### v5 create and reply fields

Request fields on `POST /sandboxes`:

- `size: "micro"|"mini"|"medium"|"high"` or `limits: {cpus, mem_mib, disk_mib, pids?}` (custom). Both → `400`, neither → `medium`.
- The daemon re-validates against its ceilings (`409`).

Reply fields:

- `size` (name or `custom`) and `limits` (as applied).
- v5.1: `info` — the daemon's `SandboxInfo` right after create (name, labels, resolved timers, enforcement), authoritative over the request. The control plane copies it into its row instead of re-deriving defaults.
- `SandboxInfo` gains `size`, `limits`, `enforcement`, `usage`.

v5.1 event `sandbox.usage` (`data` = `SandboxUsage`): pushed by the guest agent on its event stream every 2 s while any exec is live and once at `exec.end`. The daemon updates `SandboxInfo.usage` from it (the 5 s poll remains for idle sandboxes), so `usage.ts` is at most 2 s old during a run.

Rules are in §3a "v5 sizes and limits".

### Event emission

Event emission is done by the proxy layer, keyed on the forwarded path:

| Forwarded path | Event |
|---|---|
| `/exec*` | `exec.start`/`exec.end` (the WS relay sniffs server frames for `"type":"exit"`) |
| `/fs/read` | `file.read` |
| `/fs/write` and `/fs/tar` PUT | `file.write` |
| `/browser/cdp` | `browser.navigate` is emitted by the pi extension via `POST /sandboxes/{id}/events` (not listed above; add as `{type, data}` body, `204`) |

## 3a. v3: lifecycle, snapshots, sessions, preview

Additive. Types live in `crates/proto` (`SandboxState`, `SnapshotInfo`, `SessionInfo`, `PreviewInfo`, …) and are mirrored in `sdk/ts/src/types.ts` and `controlplane/internal/events/types.go`. Every new qafas route below also exists on the control plane under `/api/...` with admin auth; the control plane looks the sandbox's host up and forwards (§4a).

### Lifecycle

States: `creating → ready ⇄ busy`, plus `paused`, `stopped`, `archived`, `destroyed`. Transitions are synchronous: the verb returns when the state has changed.

| Route | Tier | Effect |
|---|---|---|
| `POST /sandboxes/{id}/stop` | remote | Pause, full Firecracker snapshot (`vmstate` + `mem`) into the jail, kill the VM process. → `stopped`. `204`. |
| `POST /sandboxes/{id}/start` | remote | Restore from the snapshot, same tap name and guest IP, guest told it was restored (`POST /restored`). → `ready`. `200 SandboxInfo`. |
| `POST /sandboxes/{id}/pause` | remote | vCPUs halted, memory kept. → `paused`. `204`. |
| `POST /sandboxes/{id}/resume` | remote | → `ready`. `204`. |
| `POST /sandboxes/{id}/archive` | remote | `stop` if running, then move the snapshot to `SBX_FC_ARCHIVE_DIR/<id>/` and free the jail. → `archived`. `start` works from `archived`. `204`. |

Notes on the table:

- `stop`: the filesystem lives in guest memory (tmpfs overlay), so it is inside the snapshot.
- `start`: the restore uses the file memory backend with 4 KB pages; the huge-page path needs a UFFD handler and is the upgrade.

#### Stop and start on every tier (v4)

`stop`/`start` exist on every tier:

- `vm`: `podman stop`/`podman start`. The container overlay is kept and processes are gone. `/home/agent` and `/tmp` are tmpfs in this image, so as uid 1000 nothing outside the bind-mounted workspace survives a stop (the workspace does).
- `native`: the shim and every sandbox process are killed. The workspace is the host directory and needs no saving. `start` launches a fresh shim on the same workspace, id, token and endpoint.

Other rules:

- `pause`/`resume`/`archive` stay remote-only; `native`/`vm` answer `409 {"error":"pause needs the remote tier"}` (the verb named).
- `DELETE` works from every state.
- The scoped token survives stop/start; the `endpoint` is unchanged.
- v5.5: a Kubernetes host has `stop` and `start` only with a storage class (§3b, Disks). `stop` deletes the pod and keeps the volume claim; `start` makes a new pod on it. Processes, `/tmp` and `/dev/shm` are gone; the workspace and `/home/agent` remain. Without a storage class, `stop` and `start` answer `409 {"error":"stop needs a storage class on this cluster: set SBX_K8S_STORAGE_CLASS"}` (the verb named), and `auto_stop_secs` resolves to `0` there, whatever the request says, so the idle TTL (`ttl_secs`) ends an idle sandbox.

#### Transparent start (v4, D23)

Any proxied sandbox request (`/exec`, `/exec/ws`, `/fs/*`, `/agent/*`, `/proxy/*`, sessions, preview) that reaches a `stopped` sandbox first runs `start` (event `sandbox.started {"reason":"use"}`), then serves the request.

`paused` and `archived` are explicit states and answer `409 {"error":"sandbox is paused"}` / `{"error":"sandbox is archived"}`. So an idle-stopped sandbox looks, to a client, like a slow first call.

#### Durability across a daemon restart (v4d)

- qafas keeps a record of every live sandbox in `<state_dir>/sandboxes/<id>.json`, written at create and at every state change.
- v5.5: an unreadable sandbox record is moved aside at start, to `<id>.json.corrupt-<unix seconds>` in the same directory, and logged. `sbx_state_corrupt_records` counts such files.
- v5.5: a sandbox record is synced to disk when it is written. A create whose record cannot be written fails, and the sandbox is destroyed. A start resumes at most 8 parked sandboxes at a time.
- At start, `remote` sandboxes recorded as `stopped` or `archived` whose snapshot files are still on disk are re-adopted with the same id, endpoint, token, timers and `state_changed_at` (so `auto_delete` counts from the original stop). They are reported in the next heartbeat unchanged.
- Everything else that a previous run left (running sandboxes of any tier, records with missing files, `vm`/`native` sandboxes) is swept and reported once as `sandbox.destroyed {"reason":"daemon_restart"}`.
- An orderly shutdown (SIGTERM, which is how systemd stops the daemon on a restart or a host reboot) leaves stopped and archived `remote` sandboxes in place and **parks** every running one. A parked sandbox is stopped (memory snapshot into its jail, event `sandbox.stopped {"reason":"daemon_shutdown"}`) and marked to resume. At the next start it is restored and reported `ready` again (event `sandbox.started {"reason":"daemon_restart"}`). A park or resume that fails leaves it `stopped`, where transparent start applies.
- The park budget is 45 s for all sandboxes together.
- Only a crash (SIGKILL, power loss) loses running sandboxes; `vm`/`native` sandboxes are destroyed on any restart.
- v5.5: a Kubernetes `vm` sandbox with a volume claim follows the `remote` rules instead (§3b, Lifetime).

#### Timers

Evaluated every 5 s by qafas (all optional on `POST /sandboxes`, seconds; v4: every tier, with daemon defaults when a field is absent):

- `auto_stop_secs`: `ready` with no activity this long → `stop`. Default `SBX_AUTO_STOP_SECS` (1800; `0` disables).
- `auto_delete_secs`: `0` = ephemeral, destroyed the moment it stops; `n` = `stopped`/`archived` for n → `destroy`. Default `SBX_AUTO_DELETE_SECS` (86400; the grace period after an idle stop).
- `ttl_secs` (v2): no activity this long → `destroy`. Only consulted when `auto_stop_secs` resolves to `0` (then default `SBX_TTL_SECS`, 3600), so the two never race.
- `auto_archive_secs`: `stopped` this long → `archive` (remote only; ignored elsewhere).
- `max_age_secs`: wall clock from `created_at`, any state → `destroy`. Default `SBX_MAX_AGE_SECS` (0 = none).
- `SBX_LONG_RUNNING_SECS` (14400): running longer than this → `security.alert{rule:"sandbox.long_running"}` (§1.1); not a transition.

`SandboxInfo` reports the resolved values (never `null` for `auto_stop_secs`/`auto_delete_secs`), plus `idle_secs` and `running_secs` (v4) so a client can show "stops in …".

v5.5: work in flight holds `auto_stop_secs` and `ttl_secs`. While it lasts, `idle_secs` is 0, and the idle time starts when it ends.

- These hold the timers: a request to `/sandboxes/{id}/agent/…` until its response body ends; a WebSocket there (a shell, a streaming exec, the browser) while it is open; a preview request or WebSocket; a session command sent with `async`, until the guest says that it ended (asked every 5 s; after 12 questions with no answer it holds no longer).
- These do not: a process that a finished command left in the background; an event WebSocket; a paused sandbox; an `async` command after the daemon restarts.
- `max_age_secs` and `auto_delete_secs` are not held.
- `SBX_MAX_HOLD_SECS` (config key `max_hold_secs`, default 43200, `0` = no limit): when work has been in flight without a gap for longer, it holds no more. The idle time then counts from the last start or end of a request or command. A sandbox stopped or destroyed that way has `detail: "work in flight held the sandbox for more than N s"` on `sandbox.stopped` or `sandbox.destroyed`.

#### Events and create fields

Events: `sandbox.stopped|started|paused|resumed|archived` with `{"reason": "api"|"use"|"auto_stop"|"auto_archive"|"auto_delete"|"max_age"}`. A daemon restart adds `daemon_shutdown` and `daemon_restart` (above); v5.5 adds the stop reason `died`, with `detail` (§3b). `sandbox.destroyed` already carries `reason`. `SandboxInfo` gains `name`, `labels`, `state_changed_at` and the four timers.

`POST /sandboxes` also accepts `name` (unique among the host's live sandboxes, else `409`; the id when absent), `labels`, and `env` (added to every exec; `PROTECTED_ENV` names dropped).

### Snapshots (images)

A snapshot is a named thing a sandbox can be created from.

- v4: `template` on `POST /sandboxes` is either `base` (the built-in image, listed by `GET /snapshots` as an `active` `image` row) or the name of an `active` snapshot on this host. `building`/`error` → `409`, unknown → `404 {"error":"unknown template \"x\""}`. Nothing falls back silently.
- The warm pool is keyed by the template.
- A host serves one pooled runtime: when both `vm` and `remote` are servable, `remote` wins and `vm` is dropped from the advertised tiers (D25). Hosts advertise real capabilities, never the configured list.

| Route | Request → Response |
|---|---|
| `POST /snapshots` | `{"name","source":{"image":"node:22-bookworm"}}` or `{"dockerfile":"FROM …"}` or `{"sandbox_id":"sbx_x"}` → `202 SnapshotInfo{state:"building"}`. Builds in the background. `latest`/no tag → `400`. Name taken → `409`. |
| `GET /snapshots` | `200 [SnapshotInfo]` |
| `GET /snapshots/{name}` | `200 SnapshotInfo` |
| `DELETE /snapshots/{name}` | `204`; `409` while a live sandbox uses it as its template. |
| v5.2 `POST /snapshots/{name}/scan` | → `202 SnapshotInfo` (the row as it is). Not `active` → `409`, unknown → `404`. |
| v4 `PUT /snapshots/{name}` | `{"warm": n}` → `200 SnapshotInfo`. |

Notes on the table:

- `POST /snapshots/{name}/scan`: the template security scan runs in the background and `security` changes when it is done.
- `PUT /snapshots/{name}`: sets how many restored sandboxes the pool keeps ready for this template on this host. `base` accepts it too (its default is `SBX_POOL_SIZE`).

`SnapshotInfo`: `{name, state: building|active|error, kind: image|vm, source, created_at, bytes, error?, host_id? (control plane), v4 warm, v4 memory_snapshot, v4 warm_ready}`.

#### Per backend

- podman (`vm`): image → `podman pull` + tag; dockerfile → `podman build`; sandbox_id → `podman commit`. All `kind: image`.
- firecracker (`remote`): image/dockerfile → a rootfs ext4 built with the host's podman (what `images/build-rootfs.sh` does), `kind: image`. sandbox_id → pause + full snapshot of that VM (`kind: vm`).
- native: `501`.
- v5.5, Kubernetes (`vm`): image → used as it is, the nodes pull it; dockerfile → a BuildKit Job pushes it to a registry; sandbox_id → `409` (Kubernetes has no commit). All `kind: image`, `memory_snapshot: false`, `bytes: 0` (§3b, Templates).

Creating from a `vm` snapshot is a restore: the guest gets `POST /restored {id, ip, gw, proxy, now}` and re-plants canaries, reconfigures eth0, sets the clock and hostname; randomness is renewed. v5.4: `POST /restored` also takes `entropy`, base64 of 32 bytes the daemon draws for that restore only; the guest writes them to `/dev/urandom` and issues `RNDRESEEDCRNG` before it re-plants canaries (a missing field means the old behaviour). The guest kernel's VMGenID driver, where the guest kernel has one, reseeds the kernel pool on restore but never user space, so every guest-minted ULID (event ids, session ids, canary tokens) takes its random part from `getrandom(2)` on each call and keeps nothing in user memory. Restoring one snapshot many times is what makes this sub-100 ms. The sandbox id, canary tokens and network identity are the per-restore state and are all replaced.

#### Per host

Snapshots are per host. The control plane's `POST /api/snapshots` fans the request out to every host serving `vm` or `remote` and `GET /api/snapshots` lists one row per (host, name). Events: `snapshot.building|ready|error` with `{"name"}`.

#### v4c runtime on templates

`POST /snapshots` accepts `runtime` (`remote`|`vm`, aliases accepted).

- The control plane fans the build out to hosts advertising that runtime only. The default is the fleet default: `remote` if any host serves it, else `vm`.
- A `sandbox_id` source goes only to the host that owns the sandbox and takes its runtime.
- A runtime no host serves → `409`.
- Each host reports `SnapshotInfo.runtime` = its pooled tier. `GET /api/snapshots?runtime=` filters.

#### v4c host capabilities

`HostRegister.caps` (`HostCaps`: os, arch, cpus, mem_mib, kvm, firecracker, podman, process_sandbox, bpftrace, hugepages_mib, supported) comes from the same checks `qafas doctor` prints. `qafas doctor --json` prints them as JSON for installers. `Host.caps` is returned by `GET /api/hosts`.

#### v4 memory snapshots ("start is a restore")

`POST /snapshots` accepts `warm` (default 0) and `memory_snapshot` (default true).

- On a Firecracker host, after an `image`/`dockerfile` build the daemon boots the image once, waits for the guest agent, runs the page-cache warm-up, and captures memory + state next to the rootfs. The snapshot stays `kind: "image"` and reports `memory_snapshot: true`.
- Every sandbox created from it, pooled or not, is a restore with a fresh id, IP, canaries and clock (the same path `vm` snapshots use), never a kernel boot.
- `base` is treated the same way at daemon start (`SBX_BASE_MEMORY_SNAPSHOT`, default true). The capture lives in the state dir and is rebuilt when the rootfs or kernel changes.
- `memory_snapshot: false` keeps the boot path. Other tiers ignore the field and report `false`.

#### v4 warm pool policy

Per template the pool target is `max(warm, recent)`.

- `recent` is 1 while the template was acquired within `SBX_POOL_RECENT_SECS` (default 3600), and 0 otherwise.
- At most `SBX_POOL_RECENT_MAX`, default 4, templates hold a recency slot; the least recently used loses it.
- `base` targets `SBX_POOL_SIZE`.
- v5.5: a running pod cannot change size, so a Kubernetes warm pool serves the default size (`medium`) only. Any other size starts cold.
- `GET /pool` keys are template names and each entry carries `warm`, `target` and `restore: bool`.
- `SnapshotInfo.warm_ready` mirrors `warm` from the pool.

### v5.2 template security scan

Reference: security.md M43, D30.

Every template has a grade, computed on the host's own runtime. A throwaway sandbox of the template (booted directly on the backend like the memory-capture VM; no workspace, no events, not listed) runs `images/probe/scan.sh` through the ordinary `/exec` path as uid 1000. Each line it prints is a `SecurityCheck {id, class, ok, detail}`.

| Class | Checks | Check ids |
|---|---|---|
| `class: "boundary"` | what the tier promises | `caps`, `no_new_privs`, `seccomp`, `mount`, `userns`, `runtime_socket`, `egress_direct`, `metadata`, `dns`, `env_llm_keys`, `pid1_environ` |
| `class: "hygiene"` | what the image carries | `setid_files`, `file_caps`, `path_writable`, `system_writable`, `baked_secrets`, `sudoers` |

Grade:

- `SnapshotInfo.security = TemplateSecurity {grade, scanned_at, image_digest, findings[]}`. It is absent until a scan has run.
- `grade` is `F` when any boundary check failed, else `A` (no failed check), `B` (1–2), `C` (3+). It is a letter, not a score.
- A check that cannot run in that image (no `curl`, no `getcap`, …) says so in `detail` and counts as passed.

When the scan runs:

- after every build (before the row goes `active`);
- for `base` at daemon start unless `image_digest` is unchanged;
- on `POST /snapshots/{name}/scan`.

Policy:

- **`POST /sandboxes` with `trust: "untrusted"` on a template graded `F` → `409 {"error":"template x failed its security scan (env_llm_keys); trust=untrusted cannot use it …"}`**.
- Trusted creates are not affected, and an unscanned or `A`–`C` template is never refused.
- Grades are per host and per runtime. A Firecracker rootfs carries neither the image's `ENV` nor file capabilities, so the same Dockerfile can grade differently there.
- The control plane lists each host's row and the dashboard shows the worst.

### v5 sizes and limits

A sandbox carries `SandboxLimits {cpus, mem_mib, disk_mib, pids}`. `POST /sandboxes` takes either:

- `size`: a name from the table below, default `medium`; or
- `limits` (custom): `cpus` ≥ 0.25 in 0.25 steps, `mem_mib` ≥ 64, `disk_mib` ≥ 1, `pids` defaults to the nearest named size by memory.

Both → `400`. The table is compiled into both binaries and replaced wholesale by `SBX_SIZES` (JSON `{"name":{"cpus","mem_mib","disk_mib","pids"}}`; `medium` must remain).

| name | cpus | mem_mib | disk_mib | pids |
|---|---|---|---|---|
| `micro` | 0.5 | 512 | 512 | 128 |
| `mini` | 1 | 1024 | 1024 | 256 |
| `medium` (default; the pre-v5 unit) | 2 | 2048 | 2048 | 512 |
| `high` | 4 | 4096 | 4096 | 1024 |

`disk_mib` is the writable scratch: the `/tmp` tmpfs on `vm`, the overlay root on `remote`, `/tmp/sbx-<id>` on `native`. On `vm`/`remote` scratch is RAM-backed and charged to the memory cgroup, so it can never exceed `mem_mib` in practice. A pooled `vm` container keeps the tmpfs size it was created with (the largest configured `disk_mib`) and the memory cgroup bounds it. The bind-mounted workspace is never limited.

#### Who applies and validates

- The control plane resolves a name to numbers, applies the key's `allowed_sizes`/`max_*` (`403`), and forwards **both** `size` and `limits`.
- A daemon that receives both takes `limits` as the numbers and `size` as the label. The "not both" `400` is the client-facing rule at the control plane; a direct daemon client may send either form.
- The daemon validates the numbers again against its own ceilings: `SBX_MAX_CPUS`, `SBX_MAX_MEM_MIB`, `SBX_MAX_DISK_MIB` (default: `HostCaps.cpus`/`mem_mib`) and, on `remote`, the template RAM (`SBX_FC_MEM_MIB`). The answer is `409 {"error":"mem_mib 4096 exceeds this host's template RAM (2048)"}`.
- Only the harness or the API sets a size (pi `--size`/`SBX_SIZE`, SDK option, `sbx run --size`); MCP tool schemas never expose it (D22 applies).

#### Enforcement

Enforcement is set at create and re-applied when a pooled sandbox is handed out, always out of the workload's reach.

| Tier | Mechanism |
|---|---|
| `vm` | the container's cgroup (`cpu.max`, `memory.max`, `pids.max`, via `POST /libpod/containers/{name}/update` on acquire) |
| `remote` | an in-guest cgroup v2 leaf the root guest agent creates (`PUT /limits`) and spawns every exec into, plus the overlay tmpfs remounted to `disk_mib` and a host `cpu.max` on the VM's own cgroup (jailer `--cgroup-version 2`) |
| `native` on Linux | a cgroup v2 leaf under `/sys/fs/cgroup/sbx/<id>` and `bwrap --size` for `/tmp` |
| `native` on macOS | qafas's watchdog (see below) |
| v5.5 `vm` on Kubernetes | the pod's `resources` (memory request = limit; CPU limit, request a percentage of it). `pids` is not enforced per pod: the kubelet's `podPidsLimit` applies. Over `disk_mib` on the work volume, the kubelet evicts a pod without a volume claim; a claim's size is the provisioner's to enforce (§3b) |

Notes on the table:

- `remote`: the ceilings are on `/sys/fs/cgroup/sbx/work`, with the agent itself parked in `sbx/agent` so it is never the OOM victim.
- macOS watchdog: RSS and process count are summed over the process group every 100 ms, and scratch size every second. The group is killed over the limit with `memory limit … hit (watchdog)`, `process limit … hit (watchdog)` or `disk limit … hit (watchdog)`. CPU is not capped.

`SandboxInfo.enforcement` says which: `kernel` or `daemon`. Every enforcement hit (cgroup `memory.events oom_kill`, watchdog kill) raises `security.alert {rule:"resource.limit", severity:"low", msg:"memory limit 1024 MiB hit (oom_kill)"}` in addition to the `process.exit {signal:"KILL"}`.

#### Reply and usage

`SandboxInfo` (201 reply, `GET /sandboxes`, heartbeat) gains `size` (name or `custom`), `limits`, `enforcement` and `usage: {cpu_millis, mem_bytes, mem_peak_bytes, disk_bytes, pids, ts}`.

- Usage is sampled at the boundary on the daemon's 5 s tick, never asked of the workload. The agent's `GET /usage` reads the cgroup files and `statvfs` on `vm`/`remote`; qafas reads `/proc`/the cgroup leaf on `native`.
- `GET /metrics` adds per-sandbox gauges `sbx_sandbox_memory_bytes`, `sbx_sandbox_memory_peak_bytes`, `sbx_sandbox_cpu_seconds_total`, `sbx_sandbox_pids`, `sbx_sandbox_disk_bytes`, `sbx_sandbox_limit_memory_bytes`, `sbx_sandbox_limit_cpus`, `sbx_sandbox_limit_disk_bytes`, all `{id,tier,size,pi_session}`.
- `sbx_exec_duration_ms` buckets extend to `…, 1000, 5000, 30000, 300000`.
- `GET /sandboxes/{id}/processes` `rss_kb` is refreshed every sweep instead of sampled once.

### Workspace is optional on every tier

`workspace` on `POST /sandboxes`:

- `native` runs in a scratch directory.
- `vm` runs in the container's own `/home/agent` (no bind mount).
- `remote` runs in `/home/agent` until a tar is uploaded.
- A `host_path` is mounted at the identical path only on `native`/`vm`.
- v5.5: on Kubernetes nothing is mounted. `workspace_mode` is `upload`, and the directory must be under a workspace root (§3b).

### Sessions (persistent shells; guest-agent, reached through `/sandboxes/{id}/agent/…`)

| Route | Request → Response |
|---|---|
| `POST /sessions` | `{"id"?, "cwd"?, "env"?}` → `201 {"id"}`; one `bash` per session, alive until deleted or the sandbox stops. |
| `GET /sessions` | `200 [SessionInfo]` |
| `GET /sessions/{id}` | `200 SessionInfo{id, cwd, created_at, commands:[SessionCommand]}` (no output bodies) |
| `POST /sessions/{id}/exec` | `{"cmd","async"?,"timeout_ms"?}` → sync `200 {command_id, exit, stdout, stderr}`; async `202 {command_id}` |
| `GET /sessions/{id}/commands/{cid}` | `200 SessionCommand` with `stdout`/`stderr` (capped like `/exec`) |
| `GET /sessions/{id}/commands/{cid}/logs/ws` | WebSocket; frames as §2.1 (`stdout`/`stderr`/`exit`), replaying what is already buffered then live |
| `POST /sessions/{id}/commands/{cid}/input` | `{"data"}` → `204`; bytes to the shell's stdin while `cid` runs |
| `DELETE /sessions/{id}` | `204`; kills the shell's process group |

Correlation and limits:

- Each `exec` carries its own `X-Tool-Call-Id`. `exec.start`/`exec.end` are emitted per command, and procmon attributes the session shell's children to the current command.
- Only one command runs per session at a time (`409` otherwise).
- stderr is attributed to the command running when it arrived. A background job's late stderr lands on the next command: ponytail, a pty per command is the upgrade.

### Preview (signed access to a port inside the sandbox)

| Route | Request → Response |
|---|---|
| `POST /sandboxes/{id}/preview` | `{"port", "ttl_secs"?}` → `200 PreviewInfo{url, token, port, expires_at}` |
| `ANY /preview/{id}/{port}/{*rest}` | no bearer token: `?sbx_preview=<token>` on the first request (sets cookie `sbx_preview_<id>_<port>`) or `X-Sbx-Preview: <token>`; HTTP and WebSocket proxied to the guest's `127.0.0.1:{port}` via guest-agent `ANY /proxy/{port}/{*rest}` |

- Token: `hmac_token` over `preview:<id>:<port>` with the host's token secret; revoked with the sandbox.
- The control plane's `POST /api/sandboxes/{id}/preview` returns a URL on the control plane (`<preview base>/preview/{id}/{port}/`, below) which forwards to the host, so one hostname serves every sandbox.
- Event: `preview.created {"port"}`.

**v5.5, the preview origin (D37).** A preview serves whatever the sandbox serves, so it must not share the dashboard's origin.

- The control plane serves previews on a second listener: `SBX_PREVIEW_LISTEN` (flag `-preview-listen`, default `:7801`). It serves `ANY /preview/{id}/{port}/{*rest}` and nothing else. It uses the same TLS pair as the main listener.
- `<preview base>` is `SBX_PREVIEW_URL` (flag `-preview-url`), else the scheme and host of `<public base>` with the preview listener's port. `<public base>` is `SBX_PUBLIC_URL`, else the scheme and host of the request.
- The main listener serves no preview. It answers `/preview/{id}/{port}/…` with `307` to the same path and query on `<preview base>`.
- One exception: a request with `Service-Worker: script` there gets a script that unregisters the worker. This removes a service worker that a sandbox page registered on the dashboard's origin under an older version.
- `SBX_PREVIEW_URL` is `http(s)://host[:port]` only: no path, query, fragment or userinfo.
- The control plane refuses to start when the two listeners have the same port, or when `SBX_PREVIEW_URL` is the dashboard's origin: the origin of `SBX_PUBLIC_URL`, or the main port on `localhost`, a loopback address or the host of `SBX_LISTEN`.
- Behind a proxy that terminates TLS, set `SBX_PREVIEW_URL`.
- It does not forward `Authorization` to the worker.
- From a preview reply it removes `Clear-Site-Data`, `Strict-Transport-Security`, `Nel`, `Report-To`, `Reporting-Endpoints`, `Service-Worker-Allowed`, `Alt-Svc` and `Accept-CH`. It rewrites `Set-Cookie` from the parsed cookie, without `Domain`, and narrows a `Path` to `/preview/{id}/{port}/`. A cookie it cannot parse is dropped. On an `https` preview base the preview token cookie is `Secure`.
- The dashboard's **Open** and **Copy URL** append `?sbx_preview=<token>`.
- Dashboard pages send `Content-Security-Policy: frame-ancestors 'none'`.
- All previews share one origin.

## 3b. v5.5: the Kubernetes backend and the tunnel worker

With `SBX_K8S_NAMESPACE` set and the `vm` tier configured, the `vm` tier is pods (D35). The worker is itself a pod. It creates sandbox pods over the Kubernetes API, in one namespace only, and runs the egress proxy in its own process. The HTTP API is the one in §3 and §3a.

A sandbox pod:

- is named `sbx-<id>` with `_` turned into `-`, and labelled `qafas.dev/role=sandbox`, `qafas.dev/host=<host_id>` and `qafas.dev/sandbox=<id>`;
- has no service account token, no service links and no resolver (`dnsPolicy: None`, nameserver `127.0.0.1`);
- runs as uid and gid 1000, non-root, with seccomp `RuntimeDefault`, all capabilities dropped, no privilege escalation and a read-only root; Pod Security `restricted` admits it;
- has an init container that copies the guest agent out of the base image into a volume, makes the workspace directories (a file or link left where a directory must be is replaced) and checks the NetworkPolicy. The main container runs that guest agent, so any image with what the agent needs can be the template image;
- has `/tmp` in memory (`disk_mib`, at most half of `mem_mib`) and `/dev/shm` in memory (a quarter of `mem_mib`, at most 512 MiB), and one disk-backed volume (an `emptyDir`, size limit `disk_mib`) for the workspace roots and `/home/agent`.

What differs from podman:

| Subject | On Kubernetes |
|---|---|
| Workspace | uploaded, never mounted. It must be under a workspace root, else `409 {"error":"<path> is not under a workspace root of this cluster (…)"}` |
| Stop, start | with a storage class only (Disks, below) |
| Pause, resume, archive | `409` |
| Templates | from an image or a Dockerfile; never from a sandbox (below) |
| Warm pool | default size only (§3a) |
| `pids` | not enforced per pod |
| Capacity | what the operator declares (`SBX_K8S_CPUS`, `SBX_K8S_MEM_MIB`), not what the node has. It is also the size ceiling |
| Network | the pod reaches the worker's port 3128 only, by NetworkPolicy. The policy file, `egress_allow` and routes (§6) work as on the other tiers |

The proxy serves the worker's own sandbox pods only. Another peer, and the address of a pod that ended, gets `403` and `egress.deny` `unknown peer`.

Network check:

- At start, the worker runs a probe pod with the sandbox labels. It must reach the worker's port 3128, and must not reach port 3127, a canary that the worker also listens on. If the probe fails, `serve` exits with the reason.
- Each sandbox pod checks the same in its init container before the main container starts. It tries the proxy first, and the canary must stay blocked between two answers of the proxy, three times in a row. A pod that still reaches the canary fails the create with `NetworkPolicy is not enforced for this pod`. A pod that is stopped and started is checked again.
- The start-up probe also checks that the proxy sees each pod's own address. A cluster that rewrites pod source addresses (source NAT) stops `serve` with `pod source addresses are rewritten on this cluster`.
- A create fails if the pod's image cannot be pulled, or if no node can take the pod for 30 s.

Disks, with `SBX_K8S_STORAGE_CLASS` set:

- Every sandbox, a warm one too, has a volume claim with the pod's name (`ReadWriteOnce`, size `disk_mib`). It holds the workspace roots and `/home/agent`. The template scan and the network probe have none.
- The annotation `qafas.dev/pod` on the claim keeps the image and the size, so that `start` can make the pod again. The sandbox keeps its id, token and endpoint.
- A `base` sandbox starts on the worker's current base image. A sandbox of another image or template starts on the one it was made with.
- `qafas.dev/pod-mac` is an HMAC of that annotation under the worker's `SBX_TOKEN`. A claim without a valid one is not used: it is refused and kept. That is so for a claim whose annotation was changed, one written under another `SBX_TOKEN`, and one written by a build that did not sign it.
- The size read back from a claim is held to the host's ceilings.
- `DELETE` removes the pod and the claim.
- The size holds only as far as the storage provisioner enforces it.

Without a storage class the same volume is an `emptyDir`, and the kubelet evicts a pod that goes over `disk_mib`.

Lifetime:

- At start, and then every 5 s, the worker lists its pods and claims. It deletes those that no sandbox owns. A claim younger than 10 minutes is never swept. The claim of a record that was moved aside (§3a) is never swept while that file is there. When the records directory could not be read at start, no claim is swept until a start that reads it. A running sandbox whose pod is gone counts as dead.
- A deleted pod that is still there after 20 s (its node is down) is removed by force (`gracePeriodSeconds=0`). If it stays for 5 s more, the request fails with `pod <name> is stuck on a node that does not answer: …`.
- A kill at the memory limit can end the whole pod, the guest agent too. The sandbox is then treated as any dead pod: `resource.limit` (§1.1), and `502` for what was in flight (§3).
- A sandbox whose pod ended or vanished becomes `stopped` when it has a claim and `auto_delete_secs` is not `0`: its files are kept (`sandbox.stopped {"reason":"died","detail":…}`), and `start` or the next use makes a new pod. Else it is destroyed.
- Without a storage class, a worker restart destroys its sandboxes.
- With one, an orderly shutdown parks every running sandbox (its pod is deleted) and the next start brings it back. A stopped sandbox stays stopped. A sandbox with `auto_delete_secs: 0` is destroyed. The park budget is 45 s for all; a sandbox that cannot be parked in it is destroyed, claim included. The worker waits up to 30 s for parked sandboxes at start, then resumes the rest behind the API.
- After a crash, stopped sandboxes stay stopped. One that was `ready` or `busy`, with a claim and `auto_delete_secs` not `0`, comes back `stopped` (`sandbox.stopped {"reason":"daemon_restart"}`). The rest are destroyed.
- The records are on the worker's state volume. A worker with a new state volume deletes every claim that has its host id.
- If the storage class is removed from the settings, existing claims are left in the cluster and nothing deletes them.

Templates:

| Source | What happens |
|---|---|
| `image` | the image is used as it is. The nodes pull it, with `SBX_K8S_IMAGE_PULL_SECRET` when set |
| `dockerfile` | a BuildKit Job builds it and pushes it to a registry |
| `sandbox_id` | `409`. Through the control plane, the `202` reply carries the host's row in state `error` |

- Before a template goes `active`, the worker runs a pod of it and the security scan. A template that cannot be pulled, admitted or scanned is `error`.
- An image that declares a writable mount the pod did not ask for (`VOLUME`) fails, and the error names the path.
- Sandboxes then run the template by the digest that pod resolved (`<repo>@sha256:…`), kept in `security.image_digest`. A moved tag changes nothing. When the node reports no digest in the image's own repository, sandboxes run it by its tag, and the worker logs a warning.
- An image needs `/bin/bash`, `sh`, `base64`, coreutils, `grep`, `sed` and `find`. It needs no user of its own: the pod runs as uid 1000. The guest agent comes from the base image of the running release.
- Templates can be warm, at the default size.

A Dockerfile build:

- needs `SBX_K8S_BUILD_NAMESPACE` and `SBX_K8S_BUILD_REGISTRY`, else `409 {"error":"this cluster does not build Dockerfile templates: …"}`;
- takes a Dockerfile of at most 90 KiB. The build context holds the Dockerfile only, so `COPY` and `ADD` of local files fail;
- is one Job `qafas-build-<tag>` with rootless BuildKit, at most 2 CPUs, 4 GiB and 25 GiB of ephemeral storage, and 30 minutes. No cache is kept between builds;
- pushes `<SBX_K8S_BUILD_REGISTRY>/<name>:<16 hex>`; the nodes pull it from `SBX_K8S_BUILD_REGISTRY_PULL`, else from the same registry. A new build has a new tag;
- reports a failure with the end of the build log in `error`;
- is cancelled when the template is deleted. Deleting a built template leaves its image in the registry.

### One worker per host id (v5.5)

At start the worker takes a `coordination.k8s.io` Lease in the sandbox namespace, `qafas-<host_id>` (with `_` or `.` in the id: `qafas-<id with ->-<8 hex>`). It renews it every 10 s; it lasts 30 s. The Role needs `get`, `create` and `update` on `leases`.

- A second worker with the same host id waits, and warns once a minute. It takes over when the holder has not renewed for 30 s. An orderly shutdown releases the lease.
- A worker that finds another holder exits, without a cleanup.
- A worker frozen for longer than its lease can overlap the new holder until its next renewal, about 15 s after it runs again.
- When the Kubernetes API is down, the worker keeps running and its sandboxes stay, but it creates and deletes nothing once its lease is too old to be safe.

A call to the Kubernetes API that gets `429` or `5xx` is tried again for up to 15 s, with backoff and `Retry-After`.

### Worker settings (v5.5)

Environment variables, or the same names in `qafas.toml`: `tunnel`, `tunnel_idle` and `join_token` at the top level, the `SBX_K8S_*` values in lower case without the prefix under `[kubernetes]`. An unknown key under `[kubernetes]` is an error.

| Variable | Default | Meaning |
|---|---|---|
| `SBX_K8S_NAMESPACE` | empty | namespace for sandbox pods. Set: the `vm` tier is pods |
| `SBX_K8S_CPUS`, `SBX_K8S_MEM_MIB` | none, required | capacity this cluster offers |
| `SBX_K8S_POD_IP` | none, required | the worker pod's address (downward API); sandboxes use it as their proxy |
| `SBX_K8S_CPU_REQUEST_PERCENT` | 100 | CPU request as a percentage of the CPU limit, 1 to 100. Memory request always equals its limit |
| `SBX_K8S_WORKSPACE_ROOTS` | `/home,/Users,/workspace` | directories a workspace may be under |
| `SBX_K8S_IMAGE_PULL_SECRET` | empty | pull secret for sandbox pods |
| `SBX_K8S_API_URL`, `SBX_K8S_TOKEN_FILE`, `SBX_K8S_CA_FILE` | the in-cluster service account | the Kubernetes API |
| `SBX_K8S_STORAGE_CLASS` | empty | storage class of the sandboxes' volume claims; empty: no stop/start |
| `SBX_K8S_BUILD_NAMESPACE`, `SBX_K8S_BUILD_REGISTRY` | empty | namespace of the build Jobs, and the registry and path they push to. Both are needed for Dockerfile templates |
| `SBX_K8S_BUILD_REGISTRY_PULL` | the push registry | the same registry as the nodes reach it |
| `SBX_K8S_BUILD_REGISTRY_INSECURE` | off | the push registry is plain HTTP |
| `SBX_K8S_BUILD_PUSH_SECRET` | empty | a `kubernetes.io/dockerconfigjson` Secret in the build namespace, to push, to pull `FROM` images and the BuildKit image |
| `SBX_K8S_BUILD_IMAGE` | `moby/buildkit:v0.26.3-rootless` | the BuildKit image |
| `SBX_VM_RUNTIME` | empty | `runtimeClassName` of sandbox pods |
| `SBX_TUNNEL` | off | `1`: reach the control plane by tunnel (§4c). With the Kubernetes backend the API then listens on `127.0.0.1` |
| `SBX_TUNNEL_IDLE` | 4 | idle tunnel streams kept open |
| `SBX_JOIN_TOKEN` | empty | one-time join token (§4c). Needs `SBX_TUNNEL=1` and `SBX_CP_URL` |

On Kubernetes, `serve` also refuses a `SBX_TOKEN` shorter than 32 characters, and a `SBX_HOST_ID` that cannot be a pod label (at most 63 of `a-z`, `0-9`, `.`, `_`, `-`, with a letter or digit at both ends).

`qafas ready` exits 0 when `http://127.0.0.1:<port>/readyz` answers `200` within 2 s, else 1 with the reason. It is for a readiness probe in an image without a shell. It uses plain HTTP, so it fails with `SBX_TLS`.

## 4. Control plane HTTP API

Listens on `SBX_LISTEN` (default `:7800`); v5.5: previews are on a second listener, `SBX_PREVIEW_LISTEN` (default `:7801`, §3a Preview). Two tokens: `SBX_HOST_TOKEN` for qafas hosts, `SBX_ADMIN_TOKEN` for the UI and pi. v5.5: a joined host has its own host token (§4c). The "Auth" column below says which one a route takes.

### Hosts and ingest

| Route | Auth | Request → Response |
|---|---|---|
| `POST /api/hosts/register` | host | `{"host_id","url","backend","capacity","tiers"(v2),"tls_fingerprint"(v2)}`, v5.5 also `version` and `boot_id` (random, new at each start of the daemon) → `204` |
| `PUT /api/hosts/{id}/heartbeat` | host | `{"pool":{…},"sandboxes":[SandboxInfo]}` → `204` |
| `POST /api/events` | host | `[Event]` (≤1 s batches) → `204` |
| `GET /api/hosts` | admin | `[Host]` |
| `GET /healthz` | — | `200`; v5.5: `{"ok":true,"version":"…"}` |

`Host`: `{id, url, backend, capacity, pool, last_seen, tiers (v2), tls_fingerprint (v2), policy (v2), caps (v4c), committed: {cpus, mem_mib} (v5), connection, connected, joined (v5.5)}`.

v5.5 fields:

- `connection`: `"direct"` or `"tunnel"`. A tunnel host registers the URL `tunnel://<host_id>`.
- `connected`: a tunnel host has at least one tunnel stream, idle or in use; a direct host has a recent heartbeat.
- `joined`: the host has its own credentials (§4c).
- `version`: the daemon's version, from `register` (`HostRegister.version`). Absent for an older daemon. The control plane warns when its major and minor differ from its own.
- `clock_skew_secs`: the worker's clock minus the control plane's, from the last heartbeat (`Heartbeat.now`, RFC 3339). Absent for an older daemon. Over 300 s either way, the control plane warns once an hour.
- `tunnel_streams`: `{parked, active}`, tunnel hosts only.
- `caps.kubernetes`: the `vm` tier of this host is pods. `caps.cpus` (whole CPUs) and `caps.mem_mib` are then the declared capacity.

### Sandboxes and events

| Route | Auth | Request → Response |
|---|---|---|
| `POST /api/sandboxes` | admin | `{"template","workspace":{"host_path"},"pi_session"}` → `201 {"id","host_id","endpoint","token","tls_fingerprint"(v2)}`; placement rules below |
| `GET /api/sandboxes?state=` | admin | `[SandboxInfo + host_id]` |
| `GET /api/sandboxes/{id}` | admin | `SandboxInfo + host_id` |
| `GET /api/sandboxes/{id}/events?after=<ulid>&limit=500` | admin | `[Event]` ascending |
| v5.1 `GET /api/sandboxes/{id}/exec/ws` | admin or the owning key | the sandbox's streaming/PTY exec (§2.1) proxied as a WebSocket upgrade to the owning host with the host bearer — what `sbx shell <id>` joins through |
| `GET /api/egress?limit=500&pi_session=&sandbox_id=` | admin | `[Event]` of type `egress.*`, newest first (v4c: both filters) |
| `GET /api/events/stream?sandbox_id=&token=` | admin (query, since EventSource cannot set headers) | `text/event-stream`, `data: <Event>` lines, `: ping` every 15 s. v2: also `?pi_session=` and `?types=a,b` filters |
| v2 `GET /api/events?types=&pi_session=&sandbox_id=&after=&limit=500` | admin | global event list, newest first (used by the Overview latency sparkline: `types=exec.end&limit=200`) |
| v2 `GET /api/search?q=&limit=` | admin | events whose `cmd`, `path`, `host`, `argv` or `msg` match `q` |

Notes on the table:

- `GET /api/search`: FTS5. Every term matches as a token prefix and results are ranked by bm25; an empty `q` browses newest first.

#### Placement on `POST /api/sandboxes`

v4:

- Validates `isolation`/`trust` (aliases accepted), `name` (`[a-z0-9][a-z0-9._-]{0,63}`) and timers (`400`).
- Resolves `auto` once, Firecracker first (`remote` > `vm` > `native`; `untrusted` never `native`). No host advertising the tier → `409`.
- When `template` is not `base`, keeps only hosts where `GET /snapshots/{name}` is `active` (`409` naming the template and each host's state).
- Then picks the most free pool.
- Forwards with the concrete tier and passes the daemon's status and body through unchanged (no more `502` wrapping).
- Stores the daemon's resolved timers.
- `tls_fingerprint` is the host's, taken from the host row, so pi pins what the control plane pinned.

v5.5:

- `host_id` places the sandbox on that host, and the other placement rules still apply to it. A host that cannot take the create says why:
  - no host has the id → `404 {"error":"unknown host \"x\""}`;
  - offline → `503 {"error":"host \"east\" is not connected"}`;
  - the runtime is not offered → `409 {"error":"host \"east\" does not serve the vm runtime"}`;
  - no room now → `503 {"error":"host \"east\" does not have 4 cpus / 4096 MiB free (it has 2 cpus / 2048 MiB)"}`; an API key gets `host "east" has no room for this size`;
  - the host could never hold it → `409`, with the same text for the admin and `no host is large enough for this size` for an API key;
  - the template is not on the host → `409 {"error":"host \"east\" does not have template \"py312\""}`. A template that the host has and that is not `active` → the `409` for a template, naming that host.
- A host that is not `connected` is not a candidate.
- For a tunnel host, the reply's `endpoint` (and `info.endpoint`) is the relay address `<public base>/hosts/{host_id}/sandboxes/{id}/agent`, and `tls_fingerprint` is `""`. `<public base>` is `SBX_PUBLIC_URL`, else the scheme and host of the request. `GET /api/sandboxes`, `GET /api/sandboxes/{id}`, `GET /api/sessions/{id}` and `POST /api/sandboxes/{id}/start` return the same endpoint.

v5:

- Resolves `size`/`limits` (`400` on the §3a rules) and checks the key's `allowed_sizes`/`max_*` (`403`).
- Forwards both `size` and `limits`.
- Keeps only hosts where `committed + limits ≤ caps × overcommit` (`SBX_OVERCOMMIT_CPU`/`SBX_OVERCOMMIT_MEM`, default 1.0).
- None → `503 {"error":"no host has 4 cpus / 4096 MiB free (best: mac-local 2 cpus / 1536 MiB)"}`. v5.5: when no registered host of the tier could ever hold the size, the status is `409`.

#### Reservation (v5.5)

The control plane reserves the capacity and the API key's quota before it calls the worker, in one step with the check. So parallel creates cannot pass a limit: over `max_concurrent` or `max_per_hour` → `429`, over capacity → `503` or `409` (above).

- The reservation counts in `Host.committed` and in the key's counts.
- The create goes on when the client hangs up, so the sandbox keeps its owner.
- The request waits 240 s for the worker, then answers `504 {"error":"the sandbox is still starting"}`, with `"request_id"` when the create had one. The control plane waits 720 s for the worker.
- When the worker's reply is lost, a heartbeat gives the sandbox to its create. The create must have a `pi_session`, and be the one open reservation of that session on that host, with one unowned sandbox of the session that was not seen before the create began (and with the same `name`, when one was asked for). While such a reply is still awaited, nothing is decided. When more than one create or sandbox matches, the sandbox stays without an owner, with a warning in the log.
- A reservation that nothing claims ends after 20 minutes. v5.5: when the worker registers with a new `boot_id`, the reservations of the old process that nobody waits for end at once.

#### Repeating a create (v5.5)

`POST /api/sandboxes` takes `request_id`: 1 to 64 of `A-Z`, `a-z`, `0-9`, `_`, `-`, else `400 {"error":"invalid request_id: 1 to 64 of A-Z, a-z, 0-9, '_' or '-'"}`. It is not sent to the worker. It belongs to the caller: each API key has its own ids, and all admin calls share one set. A repeat is not counted against the key's limits.

| The first create with this id | A repeat gets |
|---|---|
| is still open | the answer of the first when it ends; after 240 s the `504` above |
| made a sandbox that exists | `201` for the same sandbox, with a new token |
| made a sandbox that is gone | `409 {"error":"this request_id was used for a sandbox that is gone"}` |
| failed | nothing is kept: the repeat creates anew |
| had another body | `409 {"error":"request_id reuse with a different request"}` |

The SDKs and `sbx` send a random `request_id` to a control plane, and repeat a create that answers `504` every 5 s for up to 10 minutes.

#### Errors and who sees them (v5.5)

The admin token gets the worker's answer, host names and figures. An API key gets:

- a placement failure without figures: `no host has room for this size` (`503`), `no host is large enough for this size` (`409`), or `host "east" has no room for this size` when it named the host;
- for a template that is not active and no named host, the sentence without the hosts' states;
- a worker's `4xx` on create, as it is;
- any other `5xx` of a worker, or an unreachable worker, on create: `the sandbox could not be created (request <id>)`, with the worker's status, or `502`/`503`;
- in `GET /api/snapshots`, `the snapshot failed; ask an administrator` in place of `error`;
- an unreachable host: `host <id> is unreachable`.

On the control plane's own `exec`, exec WebSocket, lifecycle and `preview` routes, an API key gets the worker's `4xx`, and a `5xx` whose `error` starts with `the sandbox ran out of memory ` or `the sandbox was stopped by the cluster ` (the same two pass on create). Any other `5xx` becomes `the sandbox request failed (request <id>)`. The preview listener does the same for a `stopped` sandbox. The admin gets everything.

The relay (§4c) passes a reply with a JSON `error` unchanged, to every client: the worker writes it after it has checked the sandbox token. Another `5xx` body becomes `the sandbox request failed (request <id>)`, except on `…/agent/proxy/…`, which is the sandbox's own app. The log of the control plane has the replaced reply under the id.

#### Request bodies (v5.5)

A body over the limit → `413`: 16 MiB for `register`, `heartbeat`, `events`, `join` and `exec`; 1 MiB for every other JSON route.

#### Capacity check on a wake (v5.5)

A request that wakes a sandbox through the control plane is checked against the host's free declared capacity first:

- `POST /api/sandboxes/{id}/start` of a `stopped` or `archived` sandbox;
- `POST /api/sandboxes/{id}/exec`, `GET …/exec/ws` and `GET …/processes`, of a `stopped` sandbox;
- a request on the preview listener with a valid preview token, of a `stopped` sandbox. Without one, the worker answers `401` and nothing is checked;
- on the relay (§4c): `…/agent/…`, `…/start` and `…/processes` of a `stopped` sandbox, and `…/start` of an `archived` one. The relay checks before the worker sees the token.

No room → `503`, and the request does not reach the host. The text depends on the caller:

- admin token: `host "east" cannot start this sandbox: it needs 2 cpus / 2048 MiB, free 0 cpus / 0 MiB`;
- API key: `the host has no room to start this sandbox: it needs 2 cpus / 2048 MiB`;
- relay and preview listener: `the host has no room to start this sandbox`.

Two limits:

- A request that goes straight to a worker is not checked.
- Two wakes at the same moment can both pass.

### Sessions, alerts and stats

| Route | Auth | Request → Response |
|---|---|---|
| v2 `GET /api/sessions?limit=&q=` | admin | `[{pi_session, first_ts, last_ts, sandbox_ids, hosts, events, execs, alerts:{critical,high,medium,low}, top_alert}]` newest first |
| v2 `GET /api/sessions/{id}` | admin | the row above plus `sandboxes:[SandboxInfo]` |
| v2 `GET /api/sessions/{id}/events?after=&types=&limit=` | admin | `[Event]` ascending across all sandboxes of the session |
| v2 `GET /api/sessions/{id}/trace` | admin | OTLP/JSON `ExportTraceServiceRequest` (§1.2) |
| v2 `GET /api/sessions/{id}/processes` | admin | process tree assembled from `process.*` events: `[{pid, ppid, argv, start_ts, end_ts, exit, signal?, tool_call_id, children:[…]}]`; v5.5: `exit` is always present, `null` while the process runs or after a signal |
| v2 `GET /api/alerts?severity=&pi_session=&sandbox_id=&since=&limit=` | admin | `[Event]` of type `security.alert`, newest first |
| v2 `GET /api/stats` | admin | `{sandboxes:{ready,busy,total}, hosts, events_1h, alerts_24h:{…}, exec_p50_ms, exec_p95_ms, egress:{allow_1h,deny_1h}}` |

### Templates (snapshots)

| Route | Auth | Request → Response |
|---|---|---|
| v5.2 `POST /api/snapshots/{name}/scan` | admin | fans out to every host that holds the template; `202 [SnapshotInfo]` (each host's row as it stands) |

The other snapshot routes are in §4a.

### Observability

| Route | Auth | Request → Response |
|---|---|---|
| v4 `GET /metrics` | admin or host token (Prometheus `bearer_token`) | control plane Prometheus text; metrics listed below |
| v4 `GET /api/hosts/{id}/metrics` | admin or host token | the host's own `/metrics` page, fetched with the pinned TLS and `SBX_TOKEN_SECRET`; `502` when the host is unreachable |
| v4 `GET /api/prometheus/targets` | admin or host token | Prometheus HTTP service discovery, described below |
| v4 `GET /debug/pprof/{profile}` | admin | Go `net/http/pprof` (`profile`, `heap`, `goroutine`, `trace`, …) |
| v4 `GET /api/settings/observability` | admin | `{enabled, provider:"langfuse"\|"otlp", host, public_key, secret_key_set:bool, otlp_url, otlp_headers:{}, capture:"all"\|"alerts_only", health:{delivered, dropped, last_ok_ts, last_error}}`. The secret is never returned |
| v4 `PUT /api/settings/observability` | admin | same shape minus `health`; an absent/empty `secret_key` keeps the stored one |
| v4 `POST /api/settings/observability/test` | admin | body as `PUT` (omitted fields fall back to stored) → `200 {ok, detail}` |

Notes on the table:

- `GET /api/hosts/{id}/metrics`: Prometheus never talks to a worker directly.
- v5.5: `sbxcp_events_dropped_total{host}` and `sbxcp_events_restamped_total{host}` (§4c; a name that no host has counts as `other`), `sbxcp_host_connected{host}`, `sbxcp_tunnel_streams{host,state}` (`parked`, `active`; tunnel hosts) and `sbxcp_host_clock_skew_seconds{host}`. A tunnel daemon adds `sbx_tunnel_streams{state}`, `sbx_tunnel_seconds_since_stream` and `sbx_tunnel_dial_failures_total`; every daemon adds `sbx_state_write_failing`, `sbx_state_corrupt_records` and `sbx_events_overflowed_total`.
- `GET /api/prometheus/targets`: one target per live host, `{"targets":["<cp host:port>"],"labels":{"__metrics_path__":"/api/hosts/<id>/metrics","host_id","backend","tiers"}}`, plus the control plane itself with `__metrics_path__=/metrics`.
- `PUT /api/settings/observability`: stored in the `settings` table (key `observability`) and applied live; the pusher re-reads it every batch. `enabled_at` is stamped when export turns on and only sessions active since then are pushed; turning export on never sends the history. `SBX_OTLP_URL`/`SBX_OTLP_HEADERS` seed the row on first boot only.
- `POST /api/settings/observability/test` with Langfuse: `GET <host>/api/public/health` (reachability), then an empty OTLP batch to `<host>/api/public/otel/v1/traces` with basic auth `public_key:secret_key` (credentials; Langfuse answers 401 on a bad pair). With `otlp`: the empty batch alone.

Control plane metrics (v4):

- `sbxcp_hosts{state}`, `sbxcp_sandboxes{host_id,tier,state}`, `sbxcp_events_total{type}`, `sbxcp_alerts_total{rule,severity}`.
- `sbxcp_http_requests_total{route,code}`, `sbxcp_http_request_duration_ms` (histogram), `sbxcp_api_key_sandboxes_total{key}`.
- `sbxcp_db_bytes`, `sbxcp_build_info{version}`, `go_goroutines`, `go_memstats_*`.
- v5: `sbxcp_host_capacity_cpus{host_id}`, `sbxcp_host_capacity_mem_mib{host_id}` (from `caps`), `sbxcp_host_committed_cpus{host_id}`, `sbxcp_host_committed_mem_mib{host_id}` (Σ `limits` of live sandboxes).

### Retention and the database (v5.5)

Every hour the control plane deletes events older than `SBX_RETENTION_DAYS` (default 30, `0` keeps them), and the rows of sandboxes destroyed before then. Lists cover destroyed sandboxes for that time only. A key's `sandbox_seconds` and `by_tier` keep what the removed rows added; `sandboxes_created`, `execs`, `alerts` and `egress` cover what is still stored.

One control plane uses a database: it holds a lock on `<database>.lock`, and a second one exits with `cannot lock the database; only one control plane can use it`.

At the first start on a database of an earlier version it adds its columns and indexes, and once reads the whole event table (unreadable events are counted in the log, the search index is filled). A large database takes time.

### 4a. v3 routes (admin)

| Route | Forwarded to |
|---|---|
| `POST /api/sandboxes/{id}/{stop,start,pause,resume,archive}` | the sandbox's host; row state updated from the reply |
| `POST /api/sandboxes/{id}/exec` | host's `POST /sandboxes/{id}/agent/exec`; details below |
| `POST /api/sandboxes/{id}/preview` | host; `url` rewritten to `<preview base>/preview/{id}/{port}/` (v5.5, §3a Preview) |
| `ANY /preview/{id}/{port}/{*rest}` | v5.5: on the preview listener: host's `/preview/...` (HTTP + WebSocket); on the main listener: `307` to it |
| `POST /api/snapshots` | every host serving `vm` or `remote`; `202 [SnapshotInfo]` |
| `GET /api/snapshots`, `GET /api/snapshots/{name}` | aggregated from hosts, `host_id` set |
| `DELETE /api/snapshots/{name}` | every host that has it |

`POST /api/sandboxes/{id}/exec`:

- Caller: admin, or a "sandboxes"-scope key that created the sandbox.
- Body: `{cmd,cwd?,env?,timeout_ms?}`.
- The host token and the caller's own `X-Pi-Session`/`X-Tool-Call-Id` (§7) are forwarded, not new ones.
- 120s client timeout. The daemon wakes a stopped sandbox itself (transparent start, §3a v4).
- Status and body are passed through unchanged.

Sessions need no control-plane routes: they live under `/sandboxes/{id}/agent/sessions…`, which the SDK reaches through the sandbox `endpoint`.

### 4b. API keys (v3, control plane only)

Every admin route accepts `Authorization: Bearer <SBX_ADMIN_TOKEN>` (the root credential, unchanged) **or** `Bearer <api key>`.

A key is `sbx_<prefix 8>_<secret 32>`: the prefix is stored and shown, the secret is stored as SHA-256 and shown once at creation. qafas knows nothing about keys; the control plane is the policy point.

| Route | Auth | Request → Response |
|---|---|---|
| `POST /api/keys` | admin | `{"name","scopes":["sandboxes"]\|["admin"],"limits":{…},"labels"?}` → `201 ApiKeyCreated` (the only time `key` is returned) |
| `GET /api/keys` | admin | `[ApiKey]` |
| `GET /api/keys/{id}` | admin, or the key itself | `ApiKey` |
| `DELETE /api/keys/{id}` | admin | revoke; `204`. Sandboxes it created keep running; new requests with it get `401`. |
| `GET /api/keys/{id}/usage?since=` | admin, or the key itself | `ApiKeyUsage` |
| `GET /api/keys/self` | any key | the caller's `ApiKey` (admin token → `{"id":"admin"}`) |

Types:

- `ApiKey`: `{id, name, prefix, scopes, limits, labels, created_at, last_used_at, revoked_at?, live_sandboxes, created_24h}`.
- `ApiKeyCreated` = `ApiKey + {key}`.
- `ApiKeyUsage`: `{since, sandboxes_created, live_sandboxes, execs, alerts:{critical,high,medium,low}, egress:{allow,deny}, sandbox_seconds, by_tier:{native,vm,remote}, last_used_at}` — computed from the sandboxes the key created (`sandboxes.api_key_id`) and their events.

#### Limits

`Limits` fields are all optional; absent = unlimited.

| Field | Meaning |
|---|---|
| `max_concurrent` | live sandboxes: creating/ready/busy/paused/stopped/archived |
| `max_per_hour` | creates |
| `allowed_tiers` | `["native","vm","remote"]`; v4: constrains placement, so `auto` resolves within the list |
| `max_ttl_secs` | caps `ttl_secs`, `auto_stop_secs`, `max_age_secs`; v5.5: the rule below |
| `allowed_egress` | globs the key may put in `egress_allow`; anything else `403` |
| v5 `allowed_sizes` | named sizes the key may request |
| v5 `max_cpus`, `max_mem_mib`, `max_disk_mib` | ceilings for named and custom limits alike |

Notes on the table:

- v5.5 `max_ttl_secs` (above 0): a `ttl_secs`, `auto_stop_secs` or `max_age_secs` that is `0` or over the cap becomes the cap. An absent `ttl_secs` or `auto_stop_secs` stays absent (the worker's default). An absent `max_age_secs` becomes the cap, so no sandbox of the key lives longer than it. `auto_delete_secs` is not capped.
- `allowed_tiers`: only an explicit `isolation` outside the list gets `403 {"error":"this key may use tiers [..]"}`.
- v5 limits: a request over any of them is `403 {"error":"this key may use at most 1024 MiB"}` (`… at most 1024 MiB disk`, `… at most 2 cpus`, `… sizes [mini]`). It is never clamped, so committed capacity always equals what was asked for.
- When the request names no `size`/`limits`, the default is `medium` if the key may use it, otherwise the smallest size in `allowed_sizes` that also fits the key's `max_*`. This mirrors `allowed_tiers`: only an explicit choice outside the list is refused.
- A key whose limits admit no size at all gets `403` on every create.

#### Scope rules

- `sandboxes` may call `POST /api/sandboxes`, and `GET/DELETE/lifecycle/preview` on sandboxes it created, `GET /api/sandboxes` (filtered to its own), `GET /api/snapshots`, and its own key/usage; everything else `403`.
- `admin` scope equals the admin token.
- Limit violations return `429 {"error":"max_concurrent 5 reached"}` for concurrency and rate, `403` for tier/egress/ttl.

#### Identity in replies

- `SandboxInfo` from the control plane gains `api_key_id` and `api_key_name`; `GET /api/sandboxes?api_key=<id>` filters.
- `GET /api/sessions` rows gain `api_key_id`/`api_key_name` (from the first sandbox of the session).
- `X-Sbx-Client` stays what it is: a hint from the client; the key is the identity.

Clients: SDKs and the pi extension read `SBX_API_KEY` first and fall back to `SBX_ADMIN_TOKEN`; `acquire(..., {apiKey})` / `api_key=` override.

### Host transport (v2)

An `https://` host is verified with `SBX_CA_FILE` when set, else against the `tls_fingerprint` it registered with (trust on first use, bounded by `SBX_HOST_TOKEN`). `SBX_TLS_INSECURE=1` skips verification and is logged loudly.

v5.5: none of this applies to a tunnel host. The worker dials the control plane, and it verifies the control plane's certificate (`SBX_CA_FILE` on the worker, else the system roots).

v5.5: the control plane reads at most 32 MiB of a worker reply that it buffers. Streamed proxies (exec, preview, the relay) are not buffered.

### 4c. v5.5: hosts that join by tunnel

A host that the control plane cannot dial connects outwards (D36). It joins once with a one-time token, gets credentials of its own, and keeps a few idle streams open to the control plane.

#### Routes

| Route | Auth | Request → Response |
|---|---|---|
| `POST /api/hosts/join-tokens` | admin | `{"host_id","tiers"?}` → `201 {"host_id","join_token":"qjt_<48 hex>","expires_at","tiers"}` |
| `GET /api/hosts/join-tokens` | admin | `200 [{"host_id","expires_at","tiers","state"}]`: `pending` (unused, not expired) or `joined` (joined, never registered) |
| `DELETE /api/hosts/join-tokens/{id}` | admin | `204`; cancels a pending token, or a join that no host has registered with. Never a registered host |
| `POST /api/hosts/join` | none (the join token is the credential) | `{"host_id","join_token"}` → `200 {"host_id","host_token":"qht_<48 hex>","token":"<48 hex>"}` |
| `DELETE /api/hosts/{id}` | admin | `204`; removes the host and its credentials, closes its tunnel streams, marks its sandboxes destroyed |
| `GET /api/hosts/{id}/tunnel` | host | upgrade to `qafas-tunnel/1`, below |
| `ANY /hosts/{id}/sandboxes/{sid}[/{rest}]` | none at the control plane; the worker checks the sandbox token | the relay, below |

Join tokens:

- `host_id` is 1 to 63 of `a-z`, `0-9`, `.`, `_`, `-`, with a letter or digit at both ends, else `400`.
- `tiers` is what the host may offer, from `native`, `vm` and `remote`; the default is `["vm"]`. Another value → `400`.
- A host of that id that is registered → `409 host "east" is already registered: remove the host first`. A new token for an id replaces its pending one, and the credentials of a host that joined and never registered.
- A token lasts `SBX_JOIN_TTL_SECS` (control plane, default 3600). v5.5: `join` works again with the same token until the host registers, because a reply can be lost; each call replaces the credentials of the one before. The first `register` spends the token. Only its SHA-256 is stored.
- A wrong, used or expired token → `401 {"error":"invalid join token"}`.

#### Host auth

- A host bearer is the shared `SBX_HOST_TOKEN` or one joined host's `host_token`.
- A joined host's token works for its own id only. `register` must name that id in `host_id` and give the URL `tunnel://<id>`; `heartbeat` and `tunnel` must have that id in the path. Else `403`.
- The shared token is refused (`403`) for an id that has joined.
- A joined host is offered only the tiers its join token allowed, whatever it registers.
- The control plane calls a joined host's worker with that host's `token`, and every other worker with `SBX_TOKEN_SECRET`.
- v5.5: the token of a removed host gets `410 {"error":"host removed"}` for 30 days, then `401`. The worker believes a `410` only with that body.

#### The worker's side

- `serve` exchanges `SBX_JOIN_TOKEN` at its first start and keeps the result in `<state_dir>/join.json` (mode `0600`). The file then wins over `SBX_HOST_TOKEN` and `SBX_TOKEN`. It tries again for 5 minutes, waiting 1 to 30 s, unless the answer is `400`, `401` or `409`.
- The file records the SHA-256 of the join token. A different `SBX_JOIN_TOKEN` makes the worker join again.
- A file that belongs to another `SBX_HOST_ID` stops the start.
- Only `410` says that an admin removed the host. After at least three `410` answers over at least 60 s the worker destroys its sandboxes (reason `host_removed`) and empties the warm pool. It fills the pool again if the control plane accepts it.
- On `401`, `403`, or a `410` without that body, a joined worker destroys nothing: it logs the refusal once and keeps its sandboxes. A proxy, a firewall or an older database can answer so.
- After `401`, `403` or `410` it waits 30 s before it tries again.

#### Events and heartbeats from hosts

For every host:

- `data` must be a JSON object. Missing or `null` becomes `{}`; anything else → `400`.
- A request body of `register`, `heartbeat`, `events` or `join` is at most 16 MiB (`413`).
- An event that names a sandbox of another host is dropped when either host has joined.
- With the shared token, an event's `host_id` may not be a joined host's (`403`).

For a joined host also:

- `host_id` of every event is replaced with the host's own.
- An event is dropped only when its `id` is not an upper-case ULID, or its `ts` is not RFC 3339 ending in `Z`.
- v5.5: when the `id`'s time or the `ts` is more than 10 minutes from the control plane's clock (events spooled during an outage, or a wrong clock), the event is kept with a new `id`, in the order of the batch. A `ts` in the future becomes now; a past one stays. Such an event is restamped: it is stored, but changes no sandbox state. A replayed event is stored once.
- Only the first 5000 events of a batch are taken.
- In the metrics, an unknown event type, alert rule or severity counts as `other`.
- A heartbeat cannot set `api_key_id`, or a `created_at` in the future.

Dropped events count in `sbxcp_events_dropped_total`, restamped ones in `sbxcp_events_restamped_total`. A worker drops a batch that the control plane answers `400`, splits one that it answers `413`, and keeps any other failed batch to send again.

v5.5: while the control plane does not answer, a worker holds at most 2000 events in memory and then writes them to its spool (`sbx_events_overflowed_total`). The spool holds 64 MiB and drops the oldest batches. It is sent in parts of at most 256 batches or about 4 MiB.

#### The tunnel

```
worker → cp   GET /api/hosts/{host_id}/tunnel HTTP/1.1
              Authorization: Bearer <host token>
              Connection: Upgrade
              Upgrade: qafas-tunnel/1
cp → worker   HTTP/1.1 101 Switching Protocols  (+ Connection: Upgrade, Upgrade: qafas-tunnel/1)
              ... the stream is parked; no bytes either way ...
cp → worker   "GO\n"        when the control plane needs a connection
worker → cp   "OK\n"        within 5 s, else the control plane closes it and takes another
              then plain HTTP/1.1 on the stream: the control plane is the client, the worker's API the server
```

- Without the `Upgrade` header the route answers `426`; over HTTP/2 it answers `505`.
- The worker keeps `SBX_TUNNEL_IDLE` (4) streams parked. It opens a replacement when one gets `GO`, and replaces a parked stream after 25 to 35 s. It waits 1 to 10 s after a failure and 30 s after a `401`, `403` or `410`. With no stream open it warns once a minute, and after 60 s it is not ready (`GET /readyz`, §3).
- The control plane parks at most 16 streams per host and takes the newest first.
- A request to a host with no stream at all fails at once: `502 {"error":"host x is not connected"}`. When all its streams are in use, the request waits up to 10 s. With 64 requests already waiting → `503 {"error":"host x has too many requests waiting"}`.
- Exec, preview, snapshots, metrics and WebSockets use the same streams.
- The stream is a raw upgraded connection, not WebSocket frames. A proxy between the worker and the control plane must pass the `qafas-tunnel/1` upgrade.

#### The relay

`ANY /hosts/{id}/sandboxes/{sid}` and `…/{rest}` go to the worker's `/sandboxes/{sid}/{rest}`, with the client's headers and query, WebSocket upgrades included.

- Only for a tunnel host, else `404`. A path segment that is `.`, `..`, or holds `/`, `\` or NUL after decoding → `400`.
- The control plane checks no credential here. The worker checks the sandbox's token (or its admin token), as in §3.
- Reply headers are an allowlist: `Content-Type`, `Content-Length`, `Content-Encoding`, `Transfer-Encoding`, `Cache-Control`, `Etag`, `Last-Modified`, `Date`, `Content-Disposition`, `Content-Range`, `Accept-Ranges`, `Upgrade`, `Connection` and `Sec-Websocket-*`. Every other header from the worker is removed, cookies included. The relay adds `Content-Security-Policy: sandbox` and `X-Content-Type-Options: nosniff`.
- The control plane rewrites three `2xx` JSON replies, because the worker knows only its in-cluster address: `url` of `POST …/preview` becomes `<preview base>/preview/{sid}/{port}/` (§3a Preview); `endpoint` of `GET /sandboxes/{sid}` and of `POST …/start` becomes the relay endpoint. A reply to one of these that is not JSON, or is over 1 MiB → `502 {"error":"host x sent an unusable reply"}`.
- An SDK that gets a relay endpoint reads events from `GET …/sandboxes/{sid}/events/ws`, because the relay does not forward the worker's `/events/ws`.

## 5. Tokens

- Admin: static `SBX_TOKEN` (qafas) and `SBX_ADMIN_TOKEN` (control plane). Compared in constant time.
- Scoped sandbox token: minted by the control plane with `SBX_TOKEN_SECRET`, which equals the target qafas's `SBX_TOKEN`; also minted by qafas itself when called directly.

```
payload = "<sandbox_id>:<unix_exp>"
token   = base64url(payload) + ":" + base64url(hmac_sha256(secret, payload))
```

Verify:

- Split on the last `:`, recompute, constant-time compare, check `exp`, check `sandbox_id` equals the path's `{id}`.
- Default lifetime 12 h (`SBX_TOKEN_TTL_SECS`).
- v2: `DELETE /sandboxes/{id}` puts the id in an in-memory deny set until that lifetime elapses, so a leaked token cannot be replayed against a reused id. Any request with it then answers `401 token revoked with its sandbox`, which the SDKs' `destroy()` treats as already destroyed (so destroy is idempotent).

Implemented once in `proto::hmac_token` and once in Go (~15 lines).

v5.5:

- Join token: `qjt_` + 48 hex. One use, `SBX_JOIN_TTL_SECS` (§4c).
- Joined host: `host_token` (`qht_` + 48 hex; worker → control plane) and `token` (48 hex; control plane → worker admin bearer, and the key for that worker's sandbox tokens). The control plane stores the SHA-256 of the host token, and `token` as it is.
- Kubernetes agent token: `hex(HMAC-SHA256(SBX_TOKEN, "agent:" + sandbox id))`, sent as `X-Sbx-Agent-Token` (§2).

## 6. Egress policy file (`policy/egress.json`)

```json
{
  "allow": ["github.com", "*.github.com", "registry.npmjs.org", "pypi.org", "files.pythonhosted.org"],
  "deny_cidrs_extra": [],
  "allow_private_cidrs": []
}
```

Always denied regardless of `allow`: loopback, RFC1918, link-local (`169.254.0.0/16`, `fe80::/10`), unspecified, unique-local `fd00::/8`, and `169.254.169.254` explicitly. An IPv4 address carried inside an IPv6 one (NAT64 `64:ff9b::/96`, IPv4-compatible `::/96`, 6to4 `2002::/16`) is judged by the IPv4 inside; Teredo and the local-use NAT64 prefix are always denied. Matching is on the CONNECT host or the absolute-URI host (wildmatch globs), then on every resolved address.

**`allow_private_cidrs` (v5.3).** Host file only; additive, default empty.

- An allowed name whose address falls inside one of these ranges is let through even though it is private — the internal package mirror of an air-gapped network.
- Only RFC1918 and IPv6 unique-local can be opened this way. Loopback, link-local (so `169.254.169.254`), CGNAT `100.64.0.0/10`, unspecified and multicast stay denied whatever the list says, and `deny_cidrs_extra` still wins.
- A create request's `egress_allow` adds names only, never ranges. v5.4: honoured on every tier (the proxy asks the daemon which sandbox a peer address belongs to).

**v5.5, the proxy on every tier:**

- v5.5: the proxy asks for A and AAAA separately, each for at most 3 s. A name resolves when one family answers: once one gives an address, the other gets 300 ms more, and a later answer is not used. Every address returned must pass the address rules, and only those addresses are dialled. Both without an address → `egress.deny` `dns resolution failed`. The daemon's own connections to the control plane resolve the same way.
- v5.5: an unspecified address (`::`, `0.0.0.0`) in a DNS answer is ignored, on every tier. An answer with no other address → `egress.deny` `resolves only to unspecified addresses`.
- A name is checked against `allow`, `egress_allow` and the routes before any DNS lookup. An unlisted name is refused without a query.
- A client has 10 s to send its request head.
- One peer address may hold 256 open connections; more get `503`.
- On Kubernetes, the worker pod's address and the Kubernetes API's addresses are refused, whatever `allow_private_cidrs` says.

### Routes (v5.4, D34)

`routes` bind a destination to a credential and/or per-request rules. Host file only. Everything about them is declared by the operator; no create request can add or change one.

```json
{
  "routes": [
    {
      "name": "github",
      "hosts": ["github.com", "api.github.com"],
      "ports": [443],
      "secret": "env://QAFAS_GITHUB_TOKEN",
      "env": "GITHUB_TOKEN",
      "inject": { "header": "Authorization", "format": "Bearer {secret}" },
      "rules": [{ "methods": ["GET", "POST"], "paths": ["/acme/*", "/repos/acme/*"] }],
      "trust": ["trusted"]
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `name` | `[a-z0-9_-]+`, unique. Appears in events and in the placeholder. |
| `hosts` | Host globs: a name, an address, or `*.` plus two labels or more (`*.com`, `*github.com` and `*.*` are refused); routes whose hosts overlap on a shared port and trust are refused. Allowed implicitly for the sandboxes the route applies to (see `trust`); for any other sandbox the normal rules decide, so the name is denied unless `allow` or its `egress_allow` lists it, and then it is an ordinary blind tunnel. The private-address rules still apply. |
| `ports` | Default `[443]`. Only these ports are open for the hosts, and every connection on them is intercepted, so `rules` cannot be bypassed on another port or over plain HTTP. |
| `secret` | `env://NAME` or `file:///abs/path` (not group- or world-readable). Read once at start. A reference only: the value is never logged, never in an event, never in an API reply, never in what a host reports to the control plane. |
| `env` | The sandbox environment variable that carries the **placeholder** `qafas_ph_<name>_<24 hex>` (stable across restarts, different per install). Required with `secret`. |
| `inject` | Add this header, with `{secret}` replaced, when the request carries no placeholder (clients that send credentials only after a 401). |
| `rules` | Allow-list. A request passes if one rule matches: method listed (empty = any) and path (no query) matches a glob. Empty = every request to the hosts. A miss answers `403` and raises `egress.deny` with reason `l7 rule`. |
| `trust` | Which sandboxes the route applies to: default `["trusted"]`. An untrusted sandbox gets no placeholder and no interception unless the operator lists `untrusted`. |

How it works:

- On `CONNECT host:port` for a route, the proxy answers `200`, terminates TLS with a certificate for `host` signed by a per-install CA, speaks HTTP/1.1 only (ALPN), and forwards each request over TLS to the addresses the policy approved (verified against the system roots plus `SBX_EGRESS_CA_FILE`).
- The placeholder is replaced by the secret in request header values (an `Authorization: Basic` value is decoded, replaced and re-encoded) and in query values. Every copy of the secret is removed from the response headers and body before it reaches the sandbox.
- The CA lives in `<state_dir>/egress-ca/` and is stable across restarts. qafas puts the placeholders and the CA variables (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `CARGO_HTTP_CAINFO`, `PIP_CERT`, `NODE_EXTRA_CA_CERTS`, `SBX_CA_SPKI`) in the environment of sandboxes the route applies to, and calls the guest's `POST /ca` at acquire. Chromium trusts it through `--ignore-certificate-errors-spki-list=$SBX_CA_SPKI`.
- Events: a request inside a route tunnel gives one event `{host, port, method, path, route, injected, bytes, duration_ms, peer}` (no `via`; `reason` on a deny). A connection-level deny on a route host is `{host, port, bytes, route, reason}`, v5.5 with `dns` after a lookup. Reasons: `peer lookup failed`, `upgrade other than websocket`, `upstream switched to a protocol other than websocket`, `bad request target`, the address rules' (`dns resolution failed`, `resolves to non-public address …`, `address … in deny_cidrs_extra`), `l7 rule`, `port N is not a route port`, `plain http to a route host`, `host header is not the tunnel's host`, `connect inside a route tunnel`, `encoded response cannot be scrubbed`, `tls handshake failed: …`, `upstream …`.
- Inside the tunnel the proxy refuses a `Host` header or absolute URI other than the CONNECT host (domain fronting with the secret), a CONNECT, a request target with no origin form (`400`), and an `Upgrade` other than `websocket` (`400`). On a route with `rules` it also refuses a path that is not canonical (`.`/`..` segments, empty segments, backslashes, needless escapes, `%25` followed by two hex digits, an escape that is not valid UTF-8) before the rules see it, and removes `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `X-Original-URL` and `X-Rewrite-URL` from the forwarded request; a route with a credential and no rules forwards any path. On a route with a secret it sends `Accept-Encoding: identity` upstream, drops `Range` and `If-Range`, and answers `502` for an upstream that compresses anyway (any `Content-Encoding` but `identity`, any `Transfer-Encoding` but `chunked`). The response is scrubbed of the secret in its raw, query-encoded, JSON-escaped and base64 forms, headers, body and trailers, and carries the canonical reason phrase.
- A failed peer lookup (the proxy container asking the daemon which sandbox owns an address) refuses route hosts with `peer lookup failed` instead of falling back to the host file.
- Limits: HTTP/1.1 only; the request body is not rewritten (a `_method` query parameter or body field is not touched); WebSocket upgrades pass after the rules check without body scrubbing; a secret reflected in a form the scrubber does not know, or only in part, is not scrubbed; routes are per host, not per API key or tenant (any caller who can create a `trusted` sandbox on the host gets the placeholders); Chromium's `--ignore-certificate-errors-spki-list` also accepts a server that sends the CA certificate along with its own; Java trust stores are not configured.

## 7. Correlation headers

The pi extension sends on every qafas request:

```
X-Pi-Session: <pi session id or random uuid per process>
X-Tool-Call-Id: <toolCallId passed to execute(), empty for user_bash>
X-Sbx-Client:  <library and version, v2: pi/0.83, sdk-ts/0.1>
```

qafas copies both onto events. The control plane indexes `events(pi_session, ts)`.
