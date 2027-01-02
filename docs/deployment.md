# Production deployment

This guide is for operators who install and run Qafas Sandbox on more than one host: one control plane (the server) and any number of workers (the agents), each on its own host. Read it top to bottom: what runs where, what to prepare, how to install, how to secure it, and how to run it day to day. A worker can also run inside a Kubernetes cluster; [section 9](#9-kubernetes) covers that.

- To try Qafas on one machine first, use the [README](../README.md) quick start.
- For a datacenter with no internet, read this guide, then follow [airgap.md](airgap.md).

Every command below installs this release:

```sh
V=0.3.2      # the release every command below installs  (x-release-please-version)
```

## Contents

1. [Roles](#1-roles): what runs where, and how the pieces talk
2. [Requirements](#2-requirements): operating system, per-role needs, sizing, address ranges
3. [Networking](#3-networking): ports and firewall rules
4. [OS permissions](#4-os-permissions): users, capabilities, file modes
5. [Install methods](#5-install-methods): packages, containers, tarball, Firecracker workers, `native` on Linux
6. [Tokens and TLS](#6-tokens-and-tls)
7. [Egress](#7-egress): what sandboxes may reach
8. [Operations](#8-operations): upgrades, backups, monitoring, troubleshooting, known limits
9. [Kubernetes](#9-kubernetes): install on a cluster, add more clusters, operate

## 1. Roles

| Role | What runs | How many |
|---|---|---|
| Control plane (server) | `controlplane`: the API, the dashboard, placement, alerts, the event history in SQLite | one per site |
| Worker (agent) | `qafas`: the sandboxes on this host, their egress proxy, their telemetry | one per sandbox host |
| Worker on Kubernetes (v5.5) | `qafas` in a pod: a sandbox is a pod in the same cluster; the egress proxy runs in the worker | one per cluster ([section 9](#9-kubernetes)) |
| Clients | the `sbx` CLI, the SDKs, coding agents (Claude Code, Codex, Cursor, pi) | anywhere that can reach both of the above |

```
 ┌──────────── client segment ────────────┐
 │  sbx CLI · SDKs · coding agents · browser│
 └───────┬──────────────────────┬─────────┘
         │ :7800                │ :7700 (data path)
 ┌───────▼────────┐  :7700  ┌───▼────────────────────────────┐
 │ control plane  ├────────►│ worker 1 … worker N            │
 │ :7800 + SQLite │◄────────┤ qafas + Docker/podman or KVM   │
 └────────────────┘  :7800  └───┬────────────────────────────┘
                                 │ sandbox egress (allowlist only), from the worker's own IP
                                 ▼
                       package mirrors / allowed sites
```

How the pieces work together:

- Workers register themselves. A worker dials the control plane at start, then sends a heartbeat every 10 s and its events every second. The control plane keeps no host list of its own, and placement skips a worker that has been silent for 30 s.
- Clients talk to workers directly. A client asks the control plane for a sandbox and gets back the worker's address and a token scoped to that sandbox. Exec, files, the shell and the browser then go straight to the worker, so clients need a route to every worker, not only to the control plane. v5.5: a Kubernetes worker is the exception. It connects outwards to the control plane, and the control plane relays its clients' requests.
- Each worker serves one pooled runtime: `vm` (containers on Docker or podman) or `remote` (Firecracker microVMs). A host that can do both serves `remote`.
- `native` runs commands as the daemon's own user, so it belongs only on a trusted developer machine, never on a root-run worker (section 5.5).
- Workers never talk to each other. Capacity is a calculation (section 2), not autoscaling.

## 2. Requirements

### Operating system

| Item | Requirement |
|---|---|
| Architectures | x86_64 and aarch64 (arm64), for every component |
| Validated | Ubuntu 24.04, Linux Mint 22, Rocky Linux 9 (so RHEL, Alma, CentOS Stream 9) |
| Expected to work | any systemd distribution with cgroup v2 |
| RHEL family | SELinux may stay enforcing; `vm` sandboxes then run with SELinux labelling off for their container (the workspace keeps its labels; [security.md](security.md) M42). The CLI needs Node.js 22: `dnf module enable nodejs:22`. |
| Ubuntu / Mint | nothing extra. Node.js 22 for the CLI from NodeSource, or use the `sbx` container image. |

### Per role

| Role | Needs |
|---|---|
| control plane | nothing beyond the OS: a static binary with the dashboard built in (or the `controlplane` container) |
| `vm` worker | Docker Engine 26+ or podman 4.4+ with `podman.socket`; cgroup v2. Docker below 26 is refused at start (its internal networks forwarded DNS outside, CVE-2024-29018). Optionally a sandboxing OCI runtime (gVisor `runsc`, Kata) registered with the engine (section 5.1, "Sandbox runtime"). |
| `vm` worker on Kubernetes (v5.5) | Kubernetes 1.29+ with a network plugin that enforces NetworkPolicy ([section 9](#9-kubernetes)) |
| `remote` worker | `/dev/kvm` (bare metal, or nested virtualisation), cgroup v2, `nft` (nftables), `ip` (iproute2), `mkfs.ext4` (e2fsprogs), podman for building templates, and the `qafas-firecracker` bundle (section 5.4) |
| `native` (dev only) | macOS 14+: Seatbelt (`/usr/bin/sandbox-exec`). Linux: `bwrap` (bubblewrap) on `PATH`, Landlock in the kernel (ABI 2+), and `qafas` running as the developer's own user, never as root (section 5.5). |

### Sizing

#### Workers

Every sandbox has a fixed size, and placement never overcommits by default. A worker's capacity is therefore its CPUs and memory divided by the sizes you run:

| Size | CPUs | Memory | Scratch disk | Processes |
|---|---|---|---|---|
| `micro` | 0.5 | 512 MiB | 512 MiB | 128 |
| `mini` | 1 | 1 GiB | 1 GiB | 256 |
| `medium` (default) | 2 | 2 GiB | 2 GiB | 512 |
| `high` | 4 | 4 GiB | 4 GiB | 1024 |

- Example: a 16 vCPU / 64 GiB worker runs 8 `medium` sandboxes (CPU-bound: 16 ÷ 2), or 16 `mini`. Leave 1–2 GiB for the host itself.
- Scratch disk is RAM-backed, so memory is what runs out first when sandboxes fill `/tmp`.
- To cap a host below its hardware, set `max_cpus`, `max_mem_mib`, `max_disk_mib` in `/etc/qafas/qafas.toml`.
- To overcommit deliberately, set `SBX_OVERCOMMIT_CPU` / `SBX_OVERCOMMIT_MEM` on the control plane (default 1.0; on Kubernetes, [section 9](#control-plane-settings)).
- Disk: the guest image is about 1.4 GB. Each template adds its image (`vm`) or a 2 GiB disk plus a memory capture the size of its RAM (`remote`). Templates have no quota, so size `/var/lib/qafas` for the templates you plan to keep.
- A Firecracker worker runs at most 126 microVMs. It serves the `high` size only with `[firecracker] mem_mib = 4096` or more (the guest's RAM is fixed by its template).

#### Control plane

- 2 vCPUs and 2–4 GiB RAM serve a small-to-medium fleet.
- SQLite takes on the order of 2,000 events a second.
- Its disk grows with the event history (`SBX_RETENTION_DAYS`, default 30; on Kubernetes, [section 9](#control-plane-settings)). Start with 20 GiB and watch `/var/lib/controlplane`.
- Retention deletes events, and the rows of destroyed sandboxes, after those days. Lists cover destroyed sandboxes for that time only. An API key keeps its `sandbox_seconds` and `by_tier` totals; its other usage figures cover what is still stored.
- Measured with 2 million sandbox rows: a heartbeat takes 13.5 ms (223 ms without the indexes of this release), and the retention delete blocks other queries for 326 ms (42.5 s before).

### Address ranges a worker uses

Each worker creates networks of its own. None of them may overlap a range the worker needs to reach in your datacenter.

| Runtime | Range | Change it with |
|---|---|---|
| Docker | the daemon's default pools (`172.17.0.0/16` and up, `192.168.x.0/20`) | `default-address-pools` in `/etc/docker/daemon.json`, before the first start |
| podman | `10.89.x.0/24` for the `sbx-internal` network | `default_subnet_pools` in `/etc/containers/containers.conf` |
| Firecracker | one `/30` per microVM in `172.16.1.0`–`172.16.126.255` | fixed in this release: keep that range off routes the worker needs |

## 3. Networking

### Inbound

Allow these; everything else can be denied.

| Port | Protocol | Source | Destination | Description |
|---|---|---|---|---|
| 7800 | TCP | clients, browsers | control plane | API, dashboard, event stream |
| 7801 | TCP | clients, browsers | control plane | v5.5: sandbox previews, on an origin of their own (`SBX_PREVIEW_LISTEN`) |
| 7800 | TCP | workers | control plane | registration, heartbeats (10 s), events (1 s batches); v5.5: join and the tunnel of a Kubernetes worker |
| 7800 | TCP | Prometheus (optional) | control plane | metrics; worker metrics are fetched *through* the control plane |
| 7700 | TCP | control plane | workers | create, destroy, lifecycle, worker metrics, preview URLs |
| 7700 | TCP | clients | workers | the data path: exec, files, shell and browser (WebSocket) |
| 3128 | TCP | sandbox pods | worker pod (Kubernetes) | the egress proxy, inside the cluster only |
| 3127 | TCP | sandbox namespace | worker pod (Kubernetes) | the canary of the network check: the policy lets it in, and the sandbox pods' egress policy must block it |
| 7777 | TCP | worker pod (Kubernetes) | sandbox pods | the guest agent, inside the cluster only |
| 22 | TCP | admin bastion | all | SSH, as your site requires |

Never make these reachable from off the host:

- 3128, the egress proxy. On a Firecracker worker it listens on every interface and qafas drops it everywhere but the microVM taps. On a `vm` worker it lives inside a container.
- 3129, the proxy's relay, on the container runtime's bridge.

### Outbound

| From | To | When |
|---|---|---|
| workers | allow-listed destinations, usually TCP 443/80 | sandbox egress: the proxy runs on the worker, so traffic leaves from the worker's own IP. Perimeter rules key on worker IPs. |
| workers | DNS, UDP/TCP 53 | the proxy resolves allow-listed names on the worker; sandboxes have no resolver of their own |
| workers | your registry, TCP 443 | only when the guest image or a template's base image is not pre-loaded |
| control plane | your OTLP receiver | only if trace export is switched on |
| Kubernetes worker (v5.5) | the control plane's URL | registration, events and the tunnel. Nothing comes in to the cluster |
| all | NTP | recommended: events carry the worker's clock |

### Worker address (`public_url`)

A multi-host worker must set `public_url` to the address clients and the control plane dial (`http://worker-1.example:7700`). Without it, the worker registers `127.0.0.1`.

### Host firewall examples

```sh
# ufw — control plane
sudo ufw allow from 10.0.10.0/24 to any port 7800 proto tcp     # clients
sudo ufw allow from 10.0.10.0/24 to any port 7801 proto tcp     # clients: sandbox previews
sudo ufw allow from 10.0.20.0/24 to any port 7800 proto tcp     # workers
# ufw — worker
sudo ufw allow from 10.0.1.5 to any port 7700 proto tcp         # the control plane
sudo ufw allow from 10.0.10.0/24 to any port 7700 proto tcp     # clients

# firewalld — the same on RHEL
sudo firewall-cmd --permanent --new-zone=qafas
sudo firewall-cmd --permanent --zone=qafas --add-source=10.0.10.0/24 --add-port=7700/tcp
sudo firewall-cmd --reload
```

Docker writes its own iptables/nftables rules, but the rules above are still the whole picture:

- Qafas publishes no sandbox ports. Docker cannot publish from an internal network, and podman binds loopback only.
- The compose file uses host networking.

## 4. OS permissions

### The worker (`qafas`) runs as root

`qafas` runs as root under systemd, because it drives the container runtime's root socket, creates idmapped mounts, tap devices and nftables rules, and starts the Firecracker jailer. The unit narrows that:

- Capabilities (bounding set): `CAP_NET_ADMIN CAP_SYS_ADMIN CAP_SETUID CAP_SETGID CAP_CHOWN CAP_DAC_OVERRIDE`, plus `CAP_FOWNER CAP_MKNOD CAP_KILL` for the Firecracker jailer and for stopping microVMs. `/usr/lib/systemd/system/qafas.service` says which needs what.
- `ProtectSystem=full` (`/usr`, `/boot`, `/etc` read-only), `ProtectKernelModules`, `ProtectKernelLogs`, `RestrictRealtime`, `LockPersonality`.
- `NoNewPrivileges=no` and `ProtectHome=no` on purpose: the jailer changes uid, and workspaces live under `/home`.

### The container runtime's socket is root-equivalent

`/var/run/docker.sock` or `/run/podman/podman.sock` belongs to qafas alone. In the container install the `qafas` container holds it, so treat that container as root on the host.

### The control plane runs unprivileged

`controlplane` runs as the unprivileged `controlplane` user with no capabilities, `ProtectSystem=strict`, `ProtectHome=yes` and `PrivateDevices=yes`. It writes only `/var/lib/controlplane`.

### Sandboxes

- Sandboxes have an empty capability set, `no_new_privs`, a seccomp filter, a read-only root filesystem and no network but the proxy.
- What the boundary is depends on the tier and the host. `vm` on Linux is a container on the host's own kernel, not a VM, unless `SBX_VM_RUNTIME` names a sandboxing runtime (section 5.1); on macOS the container engine is a VM. Hostile code from several tenants belongs on a `remote` worker. [security.md](security.md) has the table.
- On podman and Firecracker they run as uid 1000, with the workspace mapped so that writes land as the directory's owner.
- On Docker, which has no idmapped mounts, they run as the workspace's owner directly, and a root-owned workspace is refused.
- Give each user a workspace they own (their home directory is the usual one).

### Files and directories

| Path | Mode | Holds |
|---|---|---|
| `/etc/controlplane/env` | 0640 root:controlplane | the three control-plane tokens, listen address, TLS paths |
| `/etc/qafas/qafas.toml` | 0640 root:root | the worker's token and host token, tiers, control-plane URL |
| `/etc/qafas/egress.json` | 0644 | the egress allowlist |
| `/var/lib/controlplane/` | controlplane | `sandbox.db` |
| `/var/lib/qafas/` | root | TLS pair, templates and their scans, the sandbox table, spooled events, the Firecracker bundle and jails |
| `/var/lib/qafas/egress-ca/` | 0700 root, `ca.key` 0600 | the egress CA, when `egress.json` has routes (section 7) |

## 5. Install methods

Pick one method for the control plane and the workers:

- [5.1 Packages](#51-packages-recommended), recommended.
- [5.2 Containers](#52-containers), from one compose file.
- [5.3 By hand, from the tarball](#53-by-hand-from-the-tarball).

Then, where it applies:

- [5.4 Firecracker workers](#54-firecracker-workers-remote-tier) turns a packaged worker into a `remote` (microVM) worker.
- [5.5 Native tier on a Linux developer machine](#55-native-tier-on-a-linux-developer-machine) sets up `native` on a developer's own Linux machine. It is not for production workers.

### 5.1 Packages (recommended)

Before you start, download `qafas-controlplane`, `qafas`, `qafas-cli` and `SHA256SUMS` as in the [README](../README.md) quick start, and check the sums. The README also sets `$A`, the package architecture the commands below use.

#### Server: on the control-plane host

1. Install the control-plane package.

   ```sh
   sudo apt install ./qafas-controlplane_$V-1_$A.deb             # or: sudo dnf install ./qafas-controlplane-$V-1.$A.rpm
   ```

2. Read the tokens the install minted. The workers need `SBX_HOST_TOKEN` and `SBX_TOKEN_SECRET`.

   ```sh
   sudo grep -E '^SBX_(ADMIN|HOST)_TOKEN|^SBX_TOKEN_SECRET' /etc/controlplane/env   # minted on install; keep them safe
   ```

#### Agents: on each worker

1. Install the worker package.

   ```sh
   sudo apt install ./qafas_$V-1_$A.deb                          # or: sudo dnf install ./qafas-$V-1.$A.rpm
   ```

2. Point the worker at the control plane.

   ```sh
   sudo editor /etc/qafas/qafas.toml
   ```

   ```toml
   cp_url     = "http://cp.example:7800"         # https://… once the control plane has TLS (section 6)
   host_token = "<SBX_HOST_TOKEN from the server>"
   token      = "<SBX_TOKEN_SECRET from the server>"
   public_url = "http://worker-1.example:7700"   # what clients and the control plane dial
   # ca_file  = "/etc/qafas/ca.crt"              # the CA an https cp_url chains to
   ```

3. Restart the worker so it registers with the new settings.

   ```sh
   sudo systemctl restart qafas
   ```

Verify: the control plane lists the worker, its tiers and its capacity.

```sh
curl -s -H "Authorization: Bearer $SBX_ADMIN_TOKEN" http://cp.example:7800/api/hosts   # the worker, its tiers and capacity
```

#### Clients

`qafas-cli` (Node.js 22) gives `sbx` and the TypeScript SDK. Or use the `sbx` container image.

#### Configuration reference

- Every key, with its default: `/usr/share/doc/qafas/qafas.toml.example`.
- Environment variables (`SBX_*`) override the file. The package pins the guest image that way (`/usr/lib/systemd/system/qafas.service.d/image.conf`), so it follows each upgrade.

#### Sandbox runtime on `vm` workers

`vm_runtime` in `/etc/qafas/qafas.toml` (or `SBX_VM_RUNTIME`) is the OCI runtime the `vm` tier's sandbox containers run under. Empty, the default, is the engine's own: `runc` on Docker, usually `crun` on podman, so on Linux a container on the host's kernel. Name a sandboxing runtime to put a user-space kernel (gVisor `runsc`) or a VM (Kata `kata`) between a sandbox and the host kernel. The egress proxy container always keeps the default runtime.

1. Install the runtime and register it with the engine. For gVisor on Docker, from a release of [gVisor](https://gvisor.dev/docs/user_guide/install/) (offline: carry its `runsc` and `containerd-shim-runsc-v1` in, like any other artifact):

   ```sh
   sudo install -m755 runsc containerd-shim-runsc-v1 /usr/local/bin/    # plus the gvisor-bin/ directory a release ships beside runsc
   sudo runsc install                                                  # adds "runsc" to "runtimes" in /etc/docker/daemon.json
   sudo systemctl restart docker
   ```

2. Set the name, restart `qafas`, and read the doctor line. The key goes at the top level, above any `[table]`; the packaged file takes an appended line.

   ```sh
   echo 'vm_runtime = "runsc"' | sudo tee -a /etc/qafas/qafas.toml
   sudo systemctl restart qafas
   sudo qafas doctor        # vm runtime   Docker 29.1.3: runsc: sandboxed (gVisor): ...
   ```

   With the container install, set `SBX_VM_RUNTIME` in `.env`; `compose.yml` passes it through (it passes only the variables it lists).

Verify: `qafas doctor` shows `vm runtime` with the name and `sandboxed (gVisor)` or `sandboxed (Kata)`; without the setting it shows `engine default` and `shared host kernel`. On macOS it says the engine is a VM.

Notes:

- The name must be one the engine has. Docker: a key of `"runtimes"` in `daemon.json` (`docker info` lists them). A name it does not know makes `qafas doctor` fail and `qafas serve` refuse to start, instead of running under the default.
- podman applies the per-container runtime only from 6.0. Before that, `doctor` fails with "ignores the create field oci_runtime": set the runtime as the engine's default in `/etc/containers/containers.conf` (under `[engine]`, `runtime = "runsc"`, and register the binary under `[engine.runtimes]` as `runsc = ["/usr/local/bin/runsc"]`; this changes every container on that engine, the proxy included) and leave `vm_runtime` empty. The line then reads `engine default, runsc`.
- gVisor was validated on Docker 29.1.3 (gVisor release-20261012.0, systrap, Ubuntu 24.04 aarch64): the template scan grades `base` A, `trust: untrusted` creates work, and the escape battery contains everything except one probe: a command can `kill -9 1` and end its own sandbox (gVisor does not give PID 1 the protection a kernel pid namespace does; a denial of service against itself, not an escape). [security.md](security.md) (Known gaps) has the details. Kata is untested.

### 5.2 Containers

The images `ghcr.io/exitcodenihil/qafas-sandbox/{controlplane,qafas,sbx}:$V` run from one compose file, per role: `deploy/docker/compose.yml` with `deploy/docker/.env.example`.

1. On the server, start the control plane.

   ```sh
   # server
   docker compose up -d controlplane
   ```

2. On each agent, give `.env` the same tokens plus the worker's own identity and addresses, then start `qafas`.

   ```sh
   # each agent: .env holds the same tokens, plus
   #   SBX_HOST_ID=worker-1  SBX_CP_URL=http://cp.example:7800  SBX_PUBLIC_URL=http://worker-1.example:7700
   docker compose up -d qafas
   ```

Verify: the `curl … /api/hosts` check at the end of section 5.1 lists the worker.

Notes:

- The `qafas` container serves the `vm` tier through the host's Docker (or podman: `CONTAINER_SOCK=/run/podman/podman.sock`). The sandboxes are ordinary host containers with the same boundary as the package install.
- Mount every directory people work in at the same path (`/home` and `/root` are there already).
- Mount your own `egress.json` over `/etc/qafas/egress.json`. Route secrets go in as compose secrets (section 7).
- The control plane's TLS pair mounts into its container (`SBX_TLS_CERT`, `SBX_TLS_KEY`; section 6).
- v5.5: previews are on port 7801. Set `SBX_PREVIEW_URL` in `.env` when browsers reach that port under another name or port; `SBX_PREVIEW_LISTEN` changes the port inside.

### 5.3 By hand, from the tarball

`qafas-$V-linux-<arch>.tar.gz` holds `bin/{qafas,guest-agent,controlplane}` and `deploy/` (the systemd units, `env.example`, `qafas.toml`). Run these steps from the extracted directory.

1. Install the binaries.

   ```sh
   sudo install -m755 bin/qafas bin/controlplane /usr/bin/
   ```

2. Create the unprivileged user the control plane runs as.

   ```sh
   sudo useradd --system --home /var/lib/controlplane --shell /usr/sbin/nologin controlplane
   ```

3. Install the configuration files, then fill in the tokens in `/etc/controlplane/env`.

   ```sh
   sudo install -Dm640 -g controlplane deploy/controlplane/env.example /etc/controlplane/env     # fill in the tokens
   sudo install -Dm640 deploy/qafas.toml /etc/qafas/qafas.toml                                   # the full reference
   ```

4. Install the systemd units.

   ```sh
   sudo install -m644 deploy/systemd/qafas.service deploy/controlplane/controlplane.service /etc/systemd/system/
   ```

5. Pin the guest image to this version, as the package does. The guest image and the daemon must be the same version: the egress proxy runs the `qafas` binary from inside that image.

   ```sh
   printf '[Service]\nEnvironment=SBX_TEMPLATE_IMAGE=ghcr.io/exitcodenihil/qafas-sandbox/sbx-base:%s\n' $V |
     sudo install -Dm644 /dev/stdin /etc/systemd/system/qafas.service.d/image.conf
   ```

6. Start both services.

   ```sh
   sudo systemctl daemon-reload && sudo systemctl enable --now controlplane qafas
   ```

Verify: the `curl … /api/hosts` check at the end of section 5.1 lists the worker.

### 5.4 Firecracker workers (`remote` tier)

The release ships `qafas-firecracker-$V-<x86_64|aarch64>.tar.zst`: Firecracker and its jailer, a guest kernel, the guest root filesystem built from this release's image, and the guest agent, laid out against `/`.

Before you start, check the `remote` worker requirements in section 2 (`/dev/kvm`, cgroup v2, nftables, iproute2, e2fsprogs).

1. Install the worker package, as in 5.1, with the tools the `remote` tier uses.

   ```sh
   sudo apt install ./qafas_$V-1_$A.deb nftables iproute2 e2fsprogs   # the worker package, as in 5.1
   ```

2. Extract the bundle onto `/`. Keep `-m`: on upgrade the new files get the current time, which tells qafas to recapture `base`.

   ```sh
   sudo tar --zstd -xpmf qafas-firecracker-$V-$(uname -m).tar.zst -C /
   ```

3. Check that KVM and Firecracker are usable.

   ```sh
   ls /dev/kvm && sudo /usr/bin/qafas doctor                           # kvm and firecracker: ok
   ```

4. Switch the worker to the `remote` tier and restart it.

   ```sh
   sudo sed -i 's/^tiers .*/tiers      = ["remote"]/' /etc/qafas/qafas.toml
   sudo systemctl restart qafas
   ```

Verify: the log shows the base capture, then the pool fills.

```sh
sudo journalctl -u qafas -n 30 --no-pager                           # "base memory snapshot captured", then the pool fills
```

#### Firecracker settings

- The packaged config already points `[firecracker]` at the bundle and keeps the jail at `/var/lib/qafas/jail`, on the same filesystem as the templates, so disks and memory captures are hard links rather than copies.
- `[firecracker] mem_mib` (default 2048) is every guest's RAM. Raise it to 4096 to serve `high`.
- Every template is a memory capture, so a create is a restore (tens of milliseconds pooled, about a second cold) rather than a boot.
- Huge pages (`hugepages = true`) speed up nested virtualisation but rule out captures, stop/start and archives. Leave them off unless you know you want that trade.
- The bundled kernel has no BTF, so in-guest process telemetry samples `/proc` every 25 ms instead of using eBPF. For eBPF, build a guest kernel from Firecracker's `microvm-kernel-ci-<arch>-6.1.config` with `DEBUG_INFO_BTF`, `BPF_SYSCALL`, `BPF_EVENTS`, `FTRACE_SYSCALLS`, `OVERLAY_FS` on and `FUNCTION_TRACER` off, and point `[firecracker] kernel` at it.

#### Host hardening

A microVM boundary is only as good as the host under it. On a worker that runs untrusted code from more than one party:

- Turn simultaneous multithreading off (`nosmt` on the kernel command line, or `echo off > /sys/devices/system/cpu/smt/control`). This closes cross-guest side channels between sibling threads.
- Turn kernel samepage merging off (`echo 0 > /sys/kernel/mm/ksm/run`) and run without swap, so one guest's memory is never shared with or written out beside another's.
- Keep the host kernel and microcode current.
- On a cloud VM, set the instance metadata service to IMDSv2 with a hop limit of 1, so nothing forwarded from the host can reach it (sandboxes already cannot: link-local is always denied).

### 5.5 Native tier on a Linux developer machine

`native` is an OS process sandbox. It runs commands as the daemon's own user, so it belongs only on a trusted developer machine, never on a root-run worker, and `trust: untrusted` never resolves to it. On macOS it needs macOS 14+ and uses Seatbelt (`/usr/bin/sandbox-exec`). This section covers Linux.

Requirements on Linux:

- `bwrap` (bubblewrap) on `PATH`.
- Landlock in the kernel, ABI 2 or later, for the filesystem rules. The network is confined by the sandbox's own network namespace.
- `qafas` running as the developer's own user, never as root. A root daemon, such as the systemd service in section 4, does not serve `native`: `qafas doctor` shows `native user` FAIL with the reason.

Check the host as the user who will run `qafas`. The `bubblewrap`, `landlock`, `native user` and `bwrap sandbox` lines are the ones `native` needs.

```sh
qafas doctor
```

#### Ubuntu 24.04 and later: allow bwrap to create user namespaces

These releases restrict unprivileged user namespaces with AppArmor (`kernel.apparmor_restrict_unprivileged_userns = 1`). `bwrap` then fails with `bwrap: setting up uid map: Permission denied`, and `qafas doctor` shows `bwrap sandbox` FAIL with that hint. An AppArmor profile that lets `bwrap` create user namespaces fixes it:

```sh
sudo tee /etc/apparmor.d/bwrap >/dev/null <<'EOF'
abi <abi/4.0>,
include <tunables/global>

profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
  include if exists <local/bwrap>
}
EOF
sudo apparmor_parser -r /etc/apparmor.d/bwrap
qafas doctor        # "bwrap sandbox  starts as this user"
```

Verify: `qafas doctor` shows `bwrap sandbox  starts as this user`.

#### What a Linux native sandbox gets

- The system is read-only.
- `/home`, `/root` and `/run` are replaced by empty tmpfs, so the user's credentials and the podman, Docker and D-Bus sockets are not visible. The user's toolchain directories (for example `~/.cargo`, `~/.rustup`, `~/.nvm`, `~/.pyenv`, `go/pkg/mod`) are bound back read-only.
- Credential paths (`~/.ssh`, `~/.aws`, `~/.config/gh`, `~/.config/gcloud`, `~/.kube`, `~/.docker`, `~/.gnupg`, `~/.netrc`, `~/.npmrc`, `~/.pypirc`) are covered, even inside the workspace.
- Writes go only to the workspace and the sandbox's scratch directory.
- A network namespace of its own with only `lo`: no address outside the sandbox is reachable. The egress proxy appears inside at the address in `HTTPS_PROXY` (`127.0.0.1:<port>`), relayed through a unix socket in the sandbox's scratch directory to the sandbox's own proxy on the host. `qafas doctor`'s `bwrap sandbox` line checks that bwrap can create the namespace.
- Every command runs under Landlock (filesystem) plus the same seccomp deny-list the `vm` tier uses. Seccomp also refuses IPv4 and IPv6 sockets other than TCP (UDP, raw, SCTP, MPTCP), as are TCP Fast Open sends.
- Private pid, uts and ipc namespaces.
- The sandbox dies with the daemon.

Its own loopback is the sandbox's: a command may listen on any port and another command in the same sandbox may connect to it (a test suite with a local server, `curl localhost:PORT`, a browser against a dev server). Nothing outside can reach that namespace, so the host cannot reach such a server on `localhost:PORT`; reach it from outside through a preview URL, as on the other tiers: `POST /sandboxes/{id}/preview` with `{"port": PORT}` returns a URL and a token (protocol §3a). On macOS the server listens on the host's loopback and is reachable there as well.

The adversarial escape battery (`make escape TIER=native`, 21 probes) passes on Ubuntu 24.04 arm64: every probe contained and alerted.

## 6. Tokens and TLS

### Tokens

| Secret | Set on | Presented by | To | For |
|---|---|---|---|---|
| `SBX_ADMIN_TOKEN` | control plane | people, the CLI, admin scripts | control plane | everything |
| API keys | dashboard → API keys | agents, SDKs (`SBX_API_KEY`) | control plane | their own sandboxes, within the sizes and tiers the key allows |
| `SBX_HOST_TOKEN` = worker `host_token` | both | workers (and Prometheus) | control plane | registering and reporting |
| `SBX_TOKEN_SECRET` = worker `token` | both | control plane | workers | administering a worker; the worker signs per-sandbox tokens with it |
| per-sandbox token | minted by the worker | clients | that worker, that sandbox only | 12 hours (`token_ttl_secs`) |
| v5.5 join token (`qjt_…`) | made on the control plane (dashboard → Hosts → Add cluster) | a new cluster's worker, once | control plane | joining; 1 hour (`SBX_JOIN_TTL_SECS`; on Kubernetes, [section 9](#control-plane-settings)) |
| v5.5 a joined cluster's host token and signing secret | made at join, kept in the worker's `join.json` and the control plane's database | that worker; the control plane | control plane; that worker | what `SBX_HOST_TOKEN` and `SBX_TOKEN_SECRET` do, for that cluster only |

- Whoever holds `SBX_HOST_TOKEN` can register a worker under any name: treat it like the admin token.
- To rotate a token, change it on both sides and restart both services.

### TLS on the control plane

1. Put a certificate and key from your CA on the server, readable by the `controlplane` group.
2. Add both paths to `/etc/controlplane/env`, then restart the control plane:

   ```sh
   SBX_TLS_CERT=/etc/controlplane/tls.crt
   SBX_TLS_KEY=/etc/controlplane/tls.key
   ```

3. On each worker, set `cp_url = "https://cp.example:7800"` and `ca_file` (or put the CA in the system bundle).
4. Clients trust the same CA: the CLI and the SDKs through `SBX_CA_FILE` (Node also honours `NODE_EXTRA_CA_CERTS`), browsers through the OS trust store.

### Sandbox previews (v5.5)

A preview URL shows a web server that runs inside a sandbox. Its pages are not trusted, so the control plane serves them on their own port, away from the dashboard's origin.

| Setting (`/etc/controlplane/env`) | Default | Meaning |
|---|---|---|
| `SBX_PREVIEW_LISTEN` | `:7801` | address of the preview listener. It uses the same TLS pair. It must not share a port with `SBX_LISTEN` |
| `SBX_PREVIEW_URL` | the request's host, or `SBX_PUBLIC_URL`'s, on the preview port | the preview origin as browsers reach it |

- Set `SBX_PREVIEW_URL` behind a reverse proxy, a load balancer or a port mapping. Behind a proxy that terminates TLS it is required.
- Its form is `http(s)://host[:port]`, with no path. Give it a name or port of its own: the control plane refuses to start when it is the dashboard's origin.
- `/preview/…` on port 7800 answers `307` to the preview origin.
- All previews share one origin: a page of one sandbox can reach another sandbox's preview in the same browser ([security.md](security.md) M58).

### TLS on workers

`tls = true` in `qafas.toml` serves the worker API, WebSockets included, over HTTPS. Choose where the certificate comes from:

| Certificate | How it is trusted |
|---|---|
| From your CA (recommended): `tls_cert` / `tls_key`, plus `SBX_CA_FILE` on the control plane pointing at that CA | every hop is verified against the CA |
| Self-signed: no `tls_cert` / `tls_key` | the worker generates a pair once into `/var/lib/qafas/tls`, and the control plane pins its fingerprint at registration (trust on first use, guarded by `SBX_HOST_TOKEN`). Clients receive the pin with each sandbox and verify against it. |

- The certificate's names must include what `public_url` says.
- To check a pin by hand: `openssl x509 -in /var/lib/qafas/tls/cert.pem -noout -fingerprint -sha256`.

## 7. Egress

Every sandbox's only way out is the proxy on its worker. The proxy reads `/etc/qafas/egress.json` at start, so restart `qafas` after editing it.

```json
{
  "allow": ["github.com", "*.github.com", "pypi.org", "files.pythonhosted.org", "registry.npmjs.org"],
  "deny_cidrs_extra": ["203.0.113.0/24"],
  "allow_private_cidrs": []
}
```

- An unspecified address (`::`, `0.0.0.0`) in a DNS answer is ignored.
- The proxy looks up IPv4 and IPv6 addresses separately, so one family that does not answer does not block a name.
- A destination must match an `allow` glob and resolve to a public address. Loopback, private ranges, link-local (so `169.254.169.254`), CGNAT and multicast are refused whatever `allow` says.
- Internal mirrors: list their private range in `allow_private_cidrs` and their names in `allow`, for example `"allow": ["nexus.corp.example"], "allow_private_cidrs": ["10.20.0.0/16"]`. Only RFC1918 and IPv6 unique-local ranges can be opened; loopback, link-local and CGNAT stay shut.
- A harness may add names for one sandbox (`egress_allow` on create; an API key can limit which names its holder may add). It can never add ranges. The model inside the sandbox can change nothing.
- Every refusal is an `egress.deny` event. Probes of metadata endpoints raise alerts on the dashboard's Alerts page.

### Routes: credentials and per-request rules

A route lets a sandbox use a credential it never holds ([D34](decisions.md#d34--credentials-are-attached-at-the-egress-proxy-for-bound-hosts-only-2026-10-20)). The sandbox gets a placeholder in an environment variable; the proxy terminates TLS for the route's hosts, swaps the placeholder for the real secret, checks each request against the route's rules, and removes the secret from every response. The full field list is in [protocol.md §6](protocol.md#routes-v54-d34).

```json
{
  "allow": ["pypi.org", "files.pythonhosted.org"],
  "routes": [
    {
      "name": "github",
      "hosts": ["github.com", "api.github.com"],
      "secret": "file:///var/lib/qafas/secrets/github.token",
      "env": "GITHUB_TOKEN",
      "inject": { "header": "Authorization", "format": "Bearer {secret}" },
      "rules": [{ "methods": ["GET", "POST"], "paths": ["/acme/*", "/repos/acme/*"] }]
    }
  ]
}
```

- **Secrets** are references: `env://NAME` (the `qafas` process's environment) or `file:///abs/path` (`chmod 600`, owned by the user `qafas` runs as). They are read once at start; edit and restart. A route whose secret cannot be read stops `qafas` from starting, and `qafas doctor` names it (`egress routes … FAIL`). The value never appears in a log, an event, an API reply or what the worker reports to the control plane.
- **Who gets it:** sandboxes whose trust the route lists, `trusted` by default. They see `GITHUB_TOKEN=qafas_ph_github_<24 hex>`. For them every connection to `github.com:443` is intercepted, and `github.com` on any other port or over plain HTTP is refused. An untrusted sandbox gets no placeholder; for it `github.com` is an ordinary name, reachable only if `allow` lists it, and then without the credential.
- **Hosts:** list exact names. A glob that covers names other people control (`*.s3.amazonaws.com`, `*.github.io`) sends them the secret. A wildcard must be the whole leftmost label with at least two labels after it (`*.example.com`): `*.com`, `*github.com` and `git*.com` are refused. Two routes that one connection could match (a host of one matches a glob of the other, on a port and a trust both list) are refused, naming both: the first would take every connection.
- **What the proxy changes in a request:** on a route with rules, `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `X-Original-URL` and `X-Rewrite-URL` are removed (the rules see only the request line; a `_method` query parameter or body field is not touched). On a route with a secret, `Accept-Encoding` becomes `identity` and `Range`/`If-Range` are removed, so the response can be scrubbed whole; a coded response (any `Content-Encoding` but `identity`, any `Transfer-Encoding` but `chunked`) is a 502. Only `Upgrade: websocket` is relayed; `h2c` or any other upgrade is a 400.
- **Clients:** the sandbox's `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `CARGO_HTTP_CAINFO` and `PIP_CERT` point at a bundle with the system roots plus the egress CA, `NODE_EXTRA_CA_CERTS` at the CA alone, and Chromium trusts it by key hash (which also makes it accept any server that sends the CA certificate along: a D34 limit). Java trust stores are not configured. HTTP/1.1 only.
- **git:** git sends credentials only after a 401, so either give the route an `inject` header, or hand git the placeholder through a credential helper:

  ```sh
  git -c credential.helper='!f(){ echo username=x-access-token; echo password=$GITHUB_TOKEN; }; f' clone https://github.com/acme/app.git
  ```

- **Internal hosts with an internal CA:** set `SBX_EGRESS_CA_FILE` (config key `egress_ca_file`) to that CA's PEM. Route hosts are verified against the system roots plus that file. A route host on a private address still needs its range in `allow_private_cidrs`.
- **The CA** lives in `<state_dir>/egress-ca/` (`/var/lib/qafas/egress-ca/` for the packages): `ca.pem`, and `ca.key` mode `0600`. It is made on the first start with routes and kept, so placeholders and every sandbox's trust survive restarts. To rotate it, delete the directory and restart `qafas`; running sandboxes keep the old placeholders, so recreate them. Warm pools need nothing: placeholders and the CA are handed over when a sandbox is acquired.
- **Native tier:** the sandbox runs as the daemon's own user. The state directory (it holds the CA key) and every route's `file://` secret are on a native sandbox's deny list, wherever they are and whatever the workspace (Seatbelt denies the read; bwrap mounts an empty tmpfs over a directory and `/dev/null` over a file). Only those paths are hidden: a copy beside the secret (an editor's backup, a rotated file) is readable wherever the daemon's user can read, which includes most of `/etc`. Keep secrets in the state directory; `qafas doctor` adds a `WARN` to the `egress routes` line for a secret under `/etc` when the native tier is on.
- **Containers (section 5.2):** pass the secret as a compose secret and point the route at it:

  ```yaml
  # compose.yml, qafas service
  services:
    qafas:
      secrets: [github_token]
      volumes:
        - ./egress.json:/etc/qafas/egress.json:ro
  secrets:
    github_token:
      file: ./github.token   # chmod 600
  ```

  Compose bind-mounts the file with the host's permissions (`mode:` is ignored outside swarm), and `qafas` refuses a secret file that is group- or world-readable, so `chmod 600` the host file. In `egress.json`: `"secret": "file:///run/secrets/github_token"`. For `SBX_EGRESS_CA_FILE`, mount the PEM into the container and set the variable to its path there. The worker hands the routes, their secrets and the CA to its proxy container in one environment variable (`SBX_ROUTES_JSON`), so anyone who can inspect containers on that host can read them: the same people who can read the secret file.
- **What is checked at start** (`serve` and `doctor` refuse a bad route, naming it, never a value): the name is `[a-z0-9_-]+` and unique; every host is a name, an address or `*.` followed by two labels or more, and no host overlaps another route's on a port and a trust both list; `ports` and `trust` are non-empty and no port is 0; `env` is a valid variable name, unique across routes, not a protected name (`HOME`, `PATH`, the proxy variables, anything starting `LD_` or `DYLD_`) and not one of the CA variables, and it needs `secret` and the other way round; the secret is at least 8 printable ASCII characters; `inject.format` contains `{secret}` and `inject.header` is not a framing or hop-by-hop header (`Host`, `Content-Length`, `Transfer-Encoding`, …); a rule's `paths` start with `/` or `*`, its methods are letters. A path glob's `*` matches across `/`.
- **`qafas doctor` reads `env://` secrets from its own shell**, not from the service's environment: under systemd run it with the service's variables (`sudo systemctl show qafas -p Environment`, or `sudo env NAME=… qafas doctor`), or it reports a missing secret for a service that is fine.
- **Operational facts:** upstream certificates are verified against the first of `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/cert.pem` that exists on the worker plus `SBX_EGRESS_CA_FILE`; with none of them every route host fails `upstream tls failed`. The upstream connect and handshake time out at 30 s. The proxy container's peer lookup waits 2 s; a lookup that fails or times out refuses a route host (`peer lookup failed`) and leaves any other name to the host file alone. The CA is valid for about ten years (delete the directory to renew it). Leaf certificates are cached for 12 hours, 256 at most. On a route with a secret, the end of each response chunk is held back until the next chunk (so a secret split across two is still found), which delays a tiny server-sent event until the next one or the end of the response.
- **Events:** each request on a route is one `egress.allow` or `egress.deny` with `method`, `path` (no query), `route` and `injected`. A rule miss is `reason: "l7 rule"`; the other refusals inside a tunnel say what they refused (`upgrade other than websocket`, `bad request target`, `encoded response cannot be scrubbed`, `host header is not the tunnel's host`), and `peer lookup failed` is a route host refused before the tunnel.

## 8. Operations

### Upgrades

1. On a worker that cannot pull, load the new guest image first ([airgap.md](airgap.md)). The new package pins it, and a worker whose image is missing does not start.
2. Upgrade the control plane, then the workers, with the same `apt`/`dnf install` command and the new files. Database migrations run forward on start. The first start on a database of an earlier version also adds indexes and reads the event table once, so a large database takes time. Your edited config files are kept:
   - apt asks when the packaged default changed too. Keep yours (`N`; unattended, `apt-get -o Dpkg::Options::=--force-confold install …`) and compare it with the new default it leaves beside it (`qafas.toml.dpkg-dist`).
   - dnf keeps yours without asking and writes `.rpmnew`.
3. On Firecracker workers, extract the new bundle with `tar -m` before restarting `qafas`. The `base` capture is redone automatically.
4. Rebuild your own templates after an upgrade (dashboard → Templates → delete and recreate, or the API): they carry the guest agent from when they were built. A template built before 0.4 has no `POST /ca`: with routes configured its sandboxes log a warning and TLS to a route host fails closed until the template is rebuilt.
5. Running `vm` and `native` sandboxes that were adopted from before 0.4 come back as untrusted and without their `egress_allow` (the live table gained those fields), so they get no route placeholders and no interception until they are recreated.

A worker restart destroys its running `vm` sandboxes; `remote` sandboxes are paused to disk and resumed. A Kubernetes worker with a storage class also brings its sandboxes back (section 9).

#### Upgrading from 0.3.2 or earlier

Sandbox previews move to port 7801. On the earlier versions a preview page ran in the dashboard's origin and could read the admin token.

Before you upgrade, back up the database. With packages or the tarball:

```sh
sudo sqlite3 /var/lib/controlplane/sandbox.db ".backup '/backup/sandbox-before-upgrade.db'"
```

With Docker Compose, in the directory of `compose.yml`:

```sh
docker compose stop controlplane
docker cp "$(docker compose ps -aq controlplane)":/var/lib/controlplane ./controlplane-backup
docker compose start controlplane
```

Then:

1. Open port 7801 to browsers, or set `SBX_PREVIEW_URL` to the URL that reaches it. Behind a proxy that terminates TLS, `SBX_PREVIEW_URL` is required (section 6).
2. Upgrade as above. With Docker Compose, take the new `compose.yml`: it passes `SBX_PREVIEW_LISTEN` and `SBX_PREVIEW_URL` to the control plane.

   ```sh
   cp compose.yml compose.yml.old
   curl -fLO https://raw.githubusercontent.com/exitCodeNihil/qafas-sandbox/v$V/deploy/docker/compose.yml
   sed -i "s/^QAFAS_VERSION=.*/QAFAS_VERSION=$V/" .env
   docker compose up -d controlplane        # then "docker compose up -d qafas" on each worker
   ```

   Copy your own changes (mounts, `egress.json`, secrets) from `compose.yml.old` first. The file uses host networking, so port 7801 is open on the host. If you changed it to `ports:`, publish `7801:7801`.
3. Reload the dashboard once in each browser that opened previews. This removes a service worker that a sandbox page may have left on the dashboard's origin.
4. If untrusted previews were ever opened, rotate `SBX_ADMIN_TOKEN` (section 6).

Also check these changes:

- Downloading a folder with an SDK or the pi extension now writes only history under `.git`, and keeps a local file that the upload leaves out. Scripts that need more must allow it (the SDK READMEs).
- An API key with `max_ttl_secs` now limits the age of its sandboxes: each one is destroyed after that time at the latest.
- The retention sweep now also removes the rows of destroyed sandboxes (section 2). Raise `SBX_RETENTION_DAYS` first if you need older lists or usage figures.

The control plane exits at start if port 7801 is taken. Its log says `listen tcp :7801: bind: address already in use`. Free the port, or set `SBX_PREVIEW_LISTEN` to another one.

#### Rolling back

The database changes only add (tables, columns, indexes and a view), so the older control plane opens the upgraded database. A rollback also gives up the preview fix: previews share the dashboard's origin again.

- Packages: install the older files, the control plane first.

  ```sh
  OLD=0.3.2     # the version you came from; A is the architecture, as in the README
  sudo apt install --allow-downgrades ./qafas-controlplane_$OLD-1_$A.deb     # or: sudo dnf downgrade ./qafas-controlplane-$OLD-1.$A.rpm
  sudo apt install --allow-downgrades ./qafas_$OLD-1_$A.deb                  # on each worker; or: sudo dnf downgrade ./qafas-$OLD-1.$A.rpm
  ```

- Docker Compose: put `compose.yml.old` back, set `QAFAS_VERSION` in `.env` to the older version, then run `docker compose up -d`.
- Helm chart: `helm rollback` ([section 9](#upgrades-and-uninstall)).

### Backups

Control plane: back up the database (safe while running) and `/etc/controlplane/env`.

```sh
sudo sqlite3 /var/lib/controlplane/sandbox.db ".backup '/backup/sandbox-$(date +%F).db'"
```

To restore: stop the service, put the file back, start it. Workers re-register by themselves.

A host that joined after the backup was made is not in the restored database. It gets `401` and keeps its sandboxes; nothing is deleted. Join it again with a new token ([section 9](#remove-a-cluster-and-add-it-again)).

On Kubernetes, see [Back up and restore a cluster](#back-up-and-restore-a-cluster).

Workers: back up `/etc/qafas/`, `/var/lib/qafas/tls/` (its pinned certificate) and, with routes, `/var/lib/qafas/egress-ca/` (keep it as private as the secrets). Templates can be rebuilt; the rest is per-sandbox state.

### Monitoring

- Metrics: the control plane serves `GET /metrics` (`sbxcp_*`) and `GET /api/prometheus/targets`, a service-discovery list that routes every worker's metrics (`sbx_*`) through the control plane, so Prometheus needs no route to the workers. Authenticate with `SBX_HOST_TOKEN` or the admin token.
- Ready-made stack: `deploy/monitoring/` holds Prometheus, Alertmanager, Grafana (fleet, security and control-plane dashboards), Jaeger and node-exporter. Run `cp .env.example .env`, set the token, then `make monitoring-up`. It scrapes the control plane on the same machine; for another machine, edit the two addresses in `prometheus.yml`.
- Traces: the dashboard's Settings → Observability pushes OTLP/HTTP to a receiver you run (Jaeger, Tempo, Langfuse self-hosted).
- For a cluster, see [Watch a cluster](#watch-a-cluster).

### Verify an install

From a checkout, with Node.js 22, run the acceptance test against the control plane. It checks every connected host, or those that `--host` names ([tests/README.md](../tests/README.md)). It has 16 checks, 11 of them on each host, so two hosts give 27 results. `--templates` adds the template build, which is skipped without it.

```sh
node tests/acceptance.mjs http://cp.example:7800 "$SBX_ADMIN_TOKEN"
```

The lines before the result start with `covered <host>`. They say what the run exercised on that host: the tier and backend, the workspace mode (`mount` or `upload`), how the memory limit showed (`outcome a`: only the process was killed; `outcome b`: the sandbox stopped), and whether stop/start and templates ran. A part that says `not run`, and every name after `skipped:`, was not checked.

### Troubleshooting

| Symptom | Look at |
|---|---|
| a worker is missing from Hosts | `journalctl -u qafas` for "host register failed": `cp_url`, `host_token`, the firewall on 7800, and `ca_file` for an https control plane |
| it is listed, but sandboxes fail to start | `public_url` is reachable from the control plane and the clients on 7700 |
| `no tier available on this host` | `sudo qafas doctor`: the runtime socket, `/dev/kvm`, the Firecracker files |
| `Docker Engine … is too old` | upgrade to Docker 26 or later |
| `vm runtime: … does not know the runtime …` (doctor FAIL, `serve` refuses) | register the runtime in `daemon.json` under `"runtimes"` and restart Docker, or fix `vm_runtime` (section 5.1) |
| `vm runtime: podman … ignores the create field oci_runtime` | podman before 6.0 cannot run one container under another runtime: set it as the engine default in `containers.conf` and leave `vm_runtime` empty (section 5.1) |
| `… is owned by root` / `… does not exist; on the Docker runtime …` | run from an existing directory a regular user owns |
| `pull …: …` on first start | the guest image is not loaded and the registry is unreachable: load it ([airgap.md](airgap.md)) |
| a changed `pool_size` has no effect | an earlier `PUT /snapshots/base {warm}` is kept in `/var/lib/qafas/snapshots/base.warm` and wins (the log says so at start): delete the file, or `PUT` the new number |
| `mem_mib … exceeds this host's template RAM` | raise `[firecracker] mem_mib`, or ask for a smaller size |
| `template … failed its security scan` | an untrusted sandbox asked for an F-graded template: open it under Templates to see why |
| `egress route "…": secret … is not set` / `… is readable by group or others` (doctor FAIL, `serve` refuses) | set the variable in the `qafas` service's environment, or `chmod 600` the file (section 7) |
| a route host answers `502` with `egress.deny` `upstream tls failed` | the host's certificate does not chain to the system roots: put its CA in `SBX_EGRESS_CA_FILE` (section 7) |
| a client in the sandbox rejects a route host's certificate | it ignores the CA variables (a Java client, a pinned certificate): point it at `$SSL_CERT_FILE` |
| `qafas doctor`: `native user` FAIL | the daemon runs as root, and a root daemon does not serve `native`: run `qafas` as the developer's own user (section 5.5) |
| `qafas doctor`: `bwrap sandbox` FAIL, `bwrap: setting up uid map: Permission denied` | AppArmor restricts unprivileged user namespaces (Ubuntu 24.04 and later): add the `bwrap` profile in section 5.5 |
| an allowed host is refused with `resolves only to unspecified addresses` | the resolver answers only `::` or `0.0.0.0` for that name, as a DNS blocker does: fix the resolver |
| an allowed host is refused with `dns resolution failed` | neither the A nor the AAAA lookup on the worker gave an address; the event's `dns` field says why. A network without working IPv6 DNS needs no workaround |
| an allowed host is refused with `resolves to non-public address ::` (0.3.2 and earlier) | upgrade: a newer worker ignores `::` |
| `504 the sandbox is still starting` | the create took over 240 s (a large image pull) and goes on. The SDKs and `sbx` repeat it for up to 10 minutes. With the API, send the same body with the same `request_id` again |
| `controlplane` exits with `cannot lock the database` | another control plane runs on this database: stop one of them |
| `413` from the control plane | a JSON body over 1 MiB (16 MiB for `exec` and host batches): send files with the file API of the sandbox |

### Known limits

- One control plane, SQLite, no high availability: keep backups. Only one control plane can use a database: it locks `<database>.lock`, and a second one exits.
- Capacity is checked on a wake only through the control plane, its relay included. A wake that does not fit answers `503`. A request that goes straight to a worker is not checked, and two wakes at the same moment can both pass.
- The idle timer does not see a process that a finished command left in the background: a sandbox with only such a process is stopped as idle.
- A worker serves one pooled runtime.
- The Firecracker `/30` range and the 126-microVM limit are fixed in this release.
- Template pulls on Docker are anonymous: pre-load private base images, or use a registry that allows anonymous pulls on the internal network.

## 9. Kubernetes

v5.5. A sandbox is a pod. The `vm` tier of a cluster is served by a `qafas` worker that runs inside that cluster ([D35](decisions.md#d35--on-kubernetes-a-sandbox-is-a-pod-served-as-the-vm-tier-by-our-own-engine-2026-12-30)). One control plane can have many clusters, and hosts outside Kubernetes beside them.

```
 clients ─► control plane :7800 ◄── outbound tunnel ── worker (cluster "east")
                  ▲                                      └ sandbox pods
                  └─────────────── outbound tunnel ── worker (home cluster)
                                                         └ sandbox pods
```

Every Kubernetes worker connects outwards, the one beside the control plane too ([D36](decisions.md#d36--clusters-join-with-a-one-time-token-and-connect-outwards-the-control-plane-relays-2026-12-30)). Clients talk to the control plane only, and it relays exec, files and shells to the worker. Size the control plane for that traffic.

### What gets installed

The Helm chart installs both parts, or the worker alone. Every release publishes it as `oci://ghcr.io/exitcodenihil/charts/qafas` and attaches `qafas-chart-$V.tgz`; its source is `deploy/helm/qafas`. With release name `qafas`:

| Object | Where | What it is |
|---|---|---|
| Deployment, Service and PVC `qafas-controlplane*` | release namespace | control plane, dashboard (7800), previews (7801), SQLite (`controlplane.enabled`) |
| StatefulSet `qafas-worker`, one replica, with a state PVC | release namespace | the worker and its egress proxy (`worker.enabled`) |
| Secret `qafas-tokens` | release namespace | admin token, host token, signing secret |
| Namespace `<release namespace>-sandboxes` | cluster | sandbox pods only; enforces Pod Security `restricted` |
| Namespace `<release namespace>-builds` | cluster | Dockerfile template builds; Pod Security `privileged`. Only with `build.enabled` |
| Role and RoleBinding | sandbox namespace, and the build namespace | the worker's rights: pods, PVCs and its Lease for sandboxes; Jobs, the build pods and their logs for builds |
| ValidatingAdmissionPolicy and its binding | cluster | bounds the pods of the build namespace. Only with `build.admissionPolicy`; the only cluster-scoped objects apart from the namespaces |
| NetworkPolicies | both | deny all for sandboxes; sandbox → worker 3128; worker → sandbox 7777 |

The worker takes no rights outside these namespaces.

The release name is `qafas` on the cluster with the control plane, and `qafas-worker` on an added cluster: the dashboard's command uses that name. So on an added cluster the StatefulSet is `qafas-worker-worker`, its pod is `qafas-worker-worker-0`, and `helm upgrade` names `qafas-worker`.

Do not scale the worker StatefulSet above one replica. One worker serves one host id: it holds a Lease in the sandbox namespace, and a second one only waits for it. For more capacity, raise `worker.capacity` or add a cluster.

### Requirements

- Kubernetes 1.29 or later, and Helm 3.14 or later.
- A network plugin that **enforces** NetworkPolicy. Some accept the objects and ignore them. The worker checks this at start and refuses to run.
- Pod Security admission, for the `restricted` label on the sandbox namespace.
- A storage class for the control plane's volume (20 GiB) and the worker's state volume (10 GiB). Empty values use the default class.
- Nodes that can pull `controlplane`, `qafas` and `sbx-base` (about 1.4 GB) from `ghcr.io` or your registry ([airgap.md](airgap.md#7-kubernetes)).
- Room for the capacity you offer, plus the warm pods: `worker.poolSize` of size `medium`, and one more for each template used in the last hour (at most `SBX_POOL_RECENT_MAX`, default 4). A warm pod reserves its full memory (2 GiB for `medium`). The control plane counts sandboxes, not warm pods.

Tested on:

- k3s 1.37.4 on Rancher Desktop (Docker runtime, kube-router);
- kind (kindnet). Use kind 0.24 or later: older kindnet does not enforce NetworkPolicy;
- the GitHub CI job `kubernetes`, on kind (`.github/workflows/e2e.yml`).

Other distributions and network plugins are not tested.

### Install on one cluster

1. Install the release's chart, with the capacity this cluster offers to sandboxes.

   ```sh
   helm install qafas oci://ghcr.io/exitcodenihil/charts/qafas --version $V -n qafas --create-namespace \
     --set worker.capacity.cpus=8 --set worker.capacity.memMib=16384
   ```

   Until the release that ships Kubernetes support, the OCI chart does not exist and `$V` names an older release: install from a checkout (`helm install qafas deploy/helm/qafas …`, with `image.registry` and `image.tag` set to images built from the same commit).

2. Open the dashboard and get the admin token.

   ```sh
   kubectl -n qafas port-forward svc/qafas-controlplane 7800:7800 7801:7801     # 7801: sandbox previews
   kubectl -n qafas get secret qafas-tokens -o jsonpath='{.data.admin}' | base64 -d
   ```

Verify: **Hosts** shows the host `qafas` with `tunnel · connected`. The worker's log says `NetworkPolicy is enforced`.

```sh
kubectl -n qafas logs statefulset/qafas-worker
```

From a checkout, the [acceptance test](#verify-an-install) checks the whole path: `node tests/acceptance.mjs http://127.0.0.1:7800 "$SBX_ADMIN_TOKEN" --host qafas`, with the port-forward running and `SBX_ADMIN_TOKEN` set as below.

### First sandbox on a cluster

1. Keep the port-forward running. It carries both ports: 7800 for the API and 7801 for previews.
2. In another terminal, set the URL and the admin token.

   ```sh
   export SBX_URL=http://127.0.0.1:7800
   export SBX_ADMIN_TOKEN=$(kubectl -n qafas get secret qafas-tokens -o jsonpath='{.data.admin}' | base64 -d)
   ```

3. Get the `sbx` CLI: the `qafas-cli` package or the `sbx` container alias, as in the [README](../README.md) quick starts. From a checkout, run `make sdk`, then `alias sbx="node $PWD/sdk/ts/bin/sbx"`.
4. Run a command from a directory under `/home`, `/Users` or `/workspace`.

   ```sh
   sbx doctor
   sbx run -- 'uname -a; python3 --version'
   ```

5. The pod works on a copy of the directory. To get the changes back, pull them.

   ```sh
   sbx run --pull -- 'date > hello.txt'     # hello.txt is now in this directory
   ```

A `409` that says `… is not under a workspace root of this cluster` means that the directory is outside `sandbox.workspaceRoots`. Change to a directory under a root, or add yours to that value.

### Expose the control plane

For real use, expose the control plane:

- Set `controlplane.service.type` to `NodePort` or `LoadBalancer`, or put your ingress in front of the Service.
- Set `controlplane.publicUrl` to the URL clients and other clusters use. Sandbox endpoints are built from it.
- Previews are a second port, 7801. With `NodePort`, a load balancer or an ingress, route it too and set `controlplane.previewUrl` to its URL (`controlplane.service.previewNodePort` fixes the node port). See section 6.
- The chart serves plain HTTP. Terminate TLS in front of it.
- A proxy in front must pass the `Upgrade: qafas-tunnel/1` request and WebSockets. One that passes only WebSocket upgrades blocks the workers.

### Add another cluster

The new cluster needs no inbound route. Its worker needs to reach the control plane's URL, and what any worker needs: DNS, the image registry and the destinations in its egress allowlist.

Before you start:

- Make the control plane reachable from the new cluster. Its Service is `ClusterIP` by default. See [Expose the control plane](#expose-the-control-plane): a `controlplane.service.type`, an Ingress or a load balancer, TLS, `controlplane.publicUrl` and `controlplane.previewUrl`.
- The worker does not use `HTTP_PROXY` or `HTTPS_PROXY` for its connection to the control plane. A site that allows only a forward proxy cannot join.
- Keep NTP on. The control plane drops events of a joined cluster whose time is more than 10 minutes off its own clock ([protocol.md §4c](protocol.md#4c-v55-hosts-that-join-by-tunnel); the counter is `sbxcp_events_dropped_total`).
- The dashboard's command does not set these values. Add them to it when they apply:

  | Value | When |
  |---|---|
  | `worker.caSecret.name` | the control plane's certificate is from your own CA ([A private CA](#a-private-ca)) |
  | `image.registry` | the images come from your registry |
  | `image.pullSecrets` | the worker pod needs a registry login |
  | `sandbox.imagePullSecret` | sandbox pods need a registry login |

1. In the dashboard, open **Hosts** → **Add cluster**. Give a name, the CPUs and memory the cluster offers, and the control plane's address as that cluster sees it.

   The name is the host id: 1 to 63 of `a-z`, `0-9`, `.`, `_`, `-`, with a letter or digit at both ends.

2. Run the command it shows on the new cluster. The token works once and expires after one hour.

   It looks like this:

   ```sh
   helm install qafas-worker oci://ghcr.io/exitcodenihil/charts/qafas --version $V -n qafas --create-namespace \
     --set controlplane.enabled=false \
     --set worker.hostId=east \
     --set worker.controlPlaneUrl=https://qafas.example.com \
     --set worker.joinToken=qjt_... \
     --set worker.capacity.cpus=8 --set worker.capacity.memMib=16384
   ```

Verify: the host appears under **Hosts** with `tunnel · connected`. Until then it is listed under **Pending**. On the new cluster:

```sh
kubectl -n qafas rollout status statefulset/qafas-worker-worker
kubectl -n qafas logs statefulset/qafas-worker-worker
```

If the join fails, the worker restarts and its log says `joining failed`. Make a new token with the same name, then upgrade the release with it:

```sh
helm upgrade qafas-worker oci://ghcr.io/exitcodenihil/charts/qafas --version $V -n qafas --reset-then-reuse-values --set worker.joinToken=qjt_...
kubectl -n qafas delete pod qafas-worker-worker-0     # a StatefulSet does not replace a pod that never became ready
```

Or uninstall first (`helm uninstall qafas-worker -n qafas`), then run the new command. If the dashboard says that the host already exists, **Remove** it first.

Without the dashboard, make the token with `POST /api/hosts/join-tokens` ([protocol.md §4c](protocol.md#4c-v55-hosts-that-join-by-tunnel)). A cluster is offered the `vm` tier unless the token says otherwise.

The worker keeps its credentials on its state volume (`join.json`). They are valid for that cluster only.

### Chart values

| Value | Default | Purpose |
|---|---|---|
| `image.registry`, `image.tag` | `ghcr.io/exitcodenihil/qafas-sandbox`, the chart's appVersion | where the three images come from. Quote the tag in a values file |
| `image.pullSecrets` | `[]` | pull secrets for the control plane and worker pods |
| `controlplane.enabled`, `worker.enabled` | `true`, `true` | which parts to install |
| `controlplane.publicUrl` | `""` | URL clients and other clusters use |
| `controlplane.previewUrl` | `""` | URL of the preview port as browsers reach it |
| `controlplane.service.type` | `ClusterIP` | `ClusterIP`, `NodePort` or `LoadBalancer` |
| `controlplane.persistence.size` | `20Gi` | the database volume. An existing claim keeps its size |
| `controlplane.resources`, `worker.resources` | requests only | `100m` and `256Mi` for the control plane, `200m` and `256Mi` for the worker. Set limits for your fleet |
| `controlplane.service.nodePort`, `previewNodePort` | `""` | fixed node ports for 7800 and 7801 |
| `controlplane.extraEnv`, `worker.extraEnv` | `[]` | more environment variables for the control plane or the worker |
| `worker.hostId` | the release name | the host id |
| `worker.controlPlaneUrl` | the in-release Service | required without the control plane |
| `worker.joinToken` | `""` | one-time token of an added cluster |
| `worker.capacity.cpus`, `memMib` | `4`, `8192` | capacity offered to sandboxes; also the largest sandbox. `cpus` is a whole number of 1 or more: the chart refuses a fraction |
| `worker.poolSize` | `2` | warm sandboxes, of size `medium` |
| `worker.tunnelIdle` | `4` | idle tunnel streams, 1 to 16 |
| `worker.caSecret.name`, `key` | `""`, `ca.crt` | private CA of the control plane URL |
| `sandbox.namespace` | `<release namespace>-sandboxes` | a namespace for sandbox pods only; never the release namespace |
| `sandbox.workspaceRoots` | `/home`, `/Users`, `/workspace` | directories a workspace may be under |
| `sandbox.storageClass` | `""` | a volume claim per sandbox, which enables stop and start |
| `sandbox.cpuRequestPercent` | `100` | CPU request as a percent of the limit. Below 100 overcommits CPU |
| `sandbox.runtimeClass` | `""` | `runtimeClassName` of sandbox pods |
| `sandbox.imagePullSecret` | `""` | pull secret for sandbox pods, in the sandbox namespace |
| `sandbox.quota.enabled`, `hard` | `false`, `{}` | a ResourceQuota on the sandbox namespace |
| `build.enabled` | `false` | build templates from a Dockerfile (below) |
| `build.registry`, `registryPull` | `""` | where builds push, and the same registry as the nodes reach it |
| `build.insecure`, `pushSecret`, `image` | `false`, `""`, `""` | a plain HTTP registry; its login; another BuildKit image |
| `build.namespace`, `createNamespace` | `<release namespace>-builds`, `true` | the namespace of the build Jobs |
| `build.admissionPolicy` | `false` | refuse privileged pods in the build namespace (Kubernetes 1.30+). Recommended with builds |
| `tokens.existingSecret` | `""` | your Secret with keys `admin`, `host`, `secret`. `secret` needs at least 32 characters |
| `egress.policy` | the chart's copy of `policy/egress.json` | `egress.json` of this cluster (section 7). A change restarts the worker |

The control plane and the worker have a start-up probe of up to 10 minutes. Both set `fsGroupChangePolicy: OnRootMismatch`, so a mount does not change the modes of the files on their volumes.

`helm template` (GitOps tools) cannot read the size of an existing claim. When you upgrade a control plane that has a smaller claim, set `controlplane.persistence.size` to that size.

`values.yaml` lists every value. Credential routes (section 7) go in `egress.policy`. Give their secrets as `env://NAME` through `worker.extraEnv`; the chart mounts no extra files.

### Control plane settings

The chart sets the tokens, the public URL and the preview URL. Give the other settings of the control plane as environment variables in `controlplane.extraEnv`:

| Variable | Default | Meaning |
|---|---|---|
| `SBX_OVERCOMMIT_CPU`, `SBX_OVERCOMMIT_MEM` | `1.0` | overcommit factor for placement |
| `SBX_RETENTION_DAYS` | `30` | days of events to keep; `0` keeps them all |
| `SBX_JOIN_TTL_SECS` | `3600` | lifetime of a join token |
| `SBX_SIZES` | the table in section 2 | JSON `{name: {cpus, mem_mib, disk_mib, pids}}`; replaces the whole table |

Put them in a values file, `control-plane.yaml`:

```yaml
controlplane:
  extraEnv:
    - name: SBX_RETENTION_DAYS
      value: "90"
```

```sh
helm upgrade qafas oci://ghcr.io/exitcodenihil/charts/qafas --version $V -n qafas --reset-then-reuse-values -f control-plane.yaml
```

The chart cannot serve TLS from the control plane: it mounts no certificate and its probes use HTTP. Terminate TLS in front of it.

### A private CA

If the control plane's certificate comes from your own CA, give the worker that CA.

```sh
kubectl create namespace qafas
kubectl -n qafas create secret generic qafas-ca --from-file=ca.crt=./corp-ca.crt
```

Add `--set worker.caSecret.name=qafas-ca` to the install command. Clients trust the same CA as in section 6.

### Choose a cluster

Without a choice, placement picks a host. To pick one:

```sh
sbx run --host east -- 'python3 --version'
```

The SDKs take `hostId` (`host_id`, `HostID`), the API takes `host_id`, and the dashboard's Create Sandbox form has a Host picker. The dashboard shows the `vm` tier of a cluster as **Kubernetes pod**.

A create that names a host does not move to another one. It answers why that host cannot take it: `404` for an id that no host has, `503` when the host is not connected or has no room, `409` when it does not serve the runtime or could never hold the size. An API key gets these without the host's figures.

### What is different in a pod

- **The folder is a copy.** It is uploaded to the same path, without build output and credentials ([security.md](security.md) M32). Changes are not copied back by themselves: use `sbx pull` (below) or download what you need before the sandbox goes. The pi extension downloads them at the end of a session.
- **Upgrade your clients.** SDKs and `sbx` from 0.3.2 or earlier send no files to a Kubernetes host: the sandbox sees an empty folder.
- **Workspace roots.** A folder outside `sandbox.workspaceRoots` is a `409`.
- **Disk.** The workspace and `/home/agent` count against the size's disk limit. Without a storage class the cluster evicts a pod that goes over it; with one, the provisioner decides. `/tmp` is memory: the disk limit, at most half of the size's memory.
- **Stop and start** need a storage class (below). Without one, an idle sandbox is destroyed after its TTL (default 1 hour).
- **No templates from a running sandbox.** Use an image or a Dockerfile (below).
- **Processes.** A size's process limit is not enforced. Set the kubelet's `podPidsLimit`.
- **Warm pool.** Only `medium` sandboxes start warm.
- **A worker restart destroys its sandboxes,** unless there is a storage class.

### Get the changes back

```sh
sbx run --pull -- 'make build'     # run, pull, destroy
sbx shell --pull                   # pull when the shell ends
sbx pull <sandbox_id>              # pull from a sandbox that runs, into the current directory (--to <dir>)
```

- Files from the sandbox replace local files of the same path. Nothing is deleted.
- Everything comes back, build output included. A local file that the upload leaves out (`.env`, `node_modules`, `build`, the `.sbxignore` rules) and that differs is kept. So a second pull does not refresh build output that the first one wrote.
- `--overwrite-ignored` (`overwriteIgnored` in the SDKs) replaces those files too. `--skip-ignored` leaves out everything the upload leaves out.
- Under `.git`, only history comes back (`objects`, `refs`, `logs`, `HEAD`, `index` and the like). Hooks, config and rebase state do not, because git could run them on your machine. `--allow-git-config` trusts the sandbox's `.git` and copies all of it.
- `--max-size <n[K|M|G]>` refuses an archive above that size (default 2G).
- Links that point outside the folder are not created. `sbx` lists what it skipped.
- When a pull fails, the sandbox is kept and `sbx` shows the command to try again. The pi extension keeps the sandbox too, and shows the `sbx pull` command.

### Stop and start

Set a storage class to keep a sandbox's files while it is stopped:

```sh
helm upgrade qafas oci://ghcr.io/exitcodenihil/charts/qafas --version $V -n qafas --reset-then-reuse-values --set sandbox.storageClass=local-path
```

On an added cluster, name the release `qafas-worker`.

Turning it on restarts the worker, which destroys the sandboxes it has. Each new sandbox then has a volume claim of its size's disk. Warm sandboxes have one too.

- `stop` (or an idle sandbox after `auto_stop_secs`, default 30 minutes) deletes the pod and keeps the claim. `start`, or the next use, makes a new pod on it.
- A sandbox is not idle while a command runs, a shell or a preview socket is open, or an `async` session command runs. A process that a finished command left in the background does not count. `max_age_secs` still applies. After 12 hours of work without a gap (`SBX_MAX_HOLD_SECS` in `worker.extraEnv`, `0` = no limit), the work no longer holds the sandbox.
- The workspace and `/home/agent` are kept. Processes, `/tmp` and `/dev/shm` are lost.
- Deleting the sandbox deletes the claim.
- A stopped sandbox is destroyed, files included, after `auto_delete_secs` (default 86400 seconds, 24 hours). Set it for one sandbox with `auto_delete_secs` in the create request (the SDKs have a matching option), or for a worker with `SBX_AUTO_DELETE_SECS` in `worker.extraEnv`. `0` destroys the sandbox the moment it stops.
- A wake is checked against the host's declared capacity only through the control plane ([Known limits](#known-limits)).
- A worker restart or upgrade parks running sandboxes and resumes them. Stopped ones stay stopped. Sandboxes with `auto_delete_secs: 0` are destroyed.
- A sandbox whose pod dies (evicted, out of memory) becomes `stopped` and keeps its files. The next use starts it.
- After a worker crash, sandboxes that were running come back `stopped`, with their files.
- A stopped `base` sandbox starts on the base image of the running release.

The worker signs what it writes on a claim with its signing secret (`secret` in the tokens, or the one of its join). If that secret changes, the sandboxes made before the change do not start: the worker's log says `sandbox not taken back`, and keeps the claims. To get them back, restore the earlier secret and restart the worker. Else copy what you need out of each claim from a pod of your own, then delete the claim. A claim made by a test build of v5.5 that did not sign claims is refused the same way.

Limits:

- Some provisioners do not enforce the claim's size (`local-path` is one). The disk limit then does not hold.
- The park budget is 45 s for all sandboxes. One that is not parked in time is destroyed with its files.
- The worker's records are on its state volume. If that volume is lost, the next start deletes the sandboxes' claims.
- If you unset the storage class later, existing claims stay in the sandbox namespace and nothing deletes them. Delete them yourself.

### Remove a cluster, and add it again

1. In **Hosts**, choose **Remove** for the cluster (or `DELETE /api/hosts/{id}`). Its credentials stop working and its sandboxes are marked destroyed. The control plane answers the worker `410`, and after about a minute the worker destroys their pods. Only the control plane's own `410` answer makes it destroy anything: a `401`, a `403` or another `410` does not. The control plane gives the `410` for 30 days; a worker that stays offline for longer keeps its sandboxes until you uninstall it.
2. Uninstall the worker on that cluster.

   ```sh
   helm uninstall qafas-worker -n qafas
   ```

To add it again, make a new join token and install as above.

To keep the install, upgrade it with the new token. A changed token restarts the worker.

```sh
helm upgrade qafas-worker oci://ghcr.io/exitcodenihil/charts/qafas --version $V -n qafas --reset-then-reuse-values --set worker.joinToken=qjt_...
```

The home cluster's worker uses the shared tokens, so **Remove** does not keep it out: it registers again. Set `worker.enabled=false` to take it away. This also deletes the sandbox namespace with every sandbox and its files on that cluster, the build namespace, and the worker's state volume. A namespace that the chart did not create (`sandbox.createNamespace: false`, `build.createNamespace: false`) stays.

### Upgrades and uninstall

Use `--reset-then-reuse-values` (Helm 3.14 or later), not `--reuse-values`: a newer chart has values the old release does not, and `--reuse-values` fails on them.

Upgrade with the new release's chart and the same values:

```sh
helm upgrade qafas oci://ghcr.io/exitcodenihil/charts/qafas --version $V -n qafas -f my-values.yaml
```

- Generated tokens are kept. `helm template` cannot read them, so GitOps tools must set `tokens.existingSecret`.
- The upgrade restarts the worker. Without a storage class this destroys its sandboxes; with one, they are parked and resumed.
- Volume sizes and storage classes are set at install and cannot change.
- Upgrade the control plane first, then the other clusters. On an added cluster, the command names `qafas-worker`.

To roll back, return to the previous revision. The database changes only add, so the older control plane opens the database.

```sh
helm rollback qafas -n qafas           # on an added cluster: helm rollback qafas-worker -n qafas
```

`helm uninstall qafas -n qafas` deletes everything the release made, including the control plane's database volume, the worker's state volume, the tokens, the sandbox namespace with its sandboxes' volume claims, and the build namespace. With `sandbox.createNamespace: false`, the namespace and its claims stay; a new install with the same host id deletes those claims at start. Images that builds pushed stay in the registry.

On an added cluster, the command is `helm uninstall qafas-worker -n qafas`. Back up first.

### Back up and restore a cluster

Two volumes hold state: `qafas-controlplane-data` (the database) and `state-qafas-worker-0` (the worker: its join record, egress CA, templates, and the records of stopped sandboxes). The control plane image has no shell, and `local-path` has no volume snapshots. So stop the workload and copy its volume from a pod of your own. The workload is down while you do this.

For the database:

```sh
kubectl -n qafas scale deployment/qafas-controlplane --replicas=0
kubectl -n qafas wait --for=delete pod -l app.kubernetes.io/component=controlplane --timeout=2m
kubectl -n qafas apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: qafas-backup
spec:
  automountServiceAccountToken: false
  restartPolicy: Never
  securityContext:
    runAsUser: 65532
    runAsGroup: 65532
    fsGroup: 65532
    fsGroupChangePolicy: OnRootMismatch
  containers:
    - name: backup
      image: ghcr.io/exitcodenihil/qafas-sandbox/sbx-base:$V
      command: ["sleep", "3600"]
      volumeMounts:
        - name: data
          mountPath: /data
  volumes:
    - name: data
      persistentVolumeClaim:
        claimName: qafas-controlplane-data
EOF
kubectl -n qafas wait --for=condition=Ready pod/qafas-backup --timeout=5m
kubectl -n qafas exec qafas-backup -- tar -C /data --exclude=./lost+found -cf - . > controlplane-data.tar
kubectl -n qafas delete pod qafas-backup
kubectl -n qafas scale deployment/qafas-controlplane --replicas=1
```

To restore, run the same commands, but replace the `tar` line with these two:

```sh
kubectl -n qafas exec qafas-backup -- find /data -mindepth 1 -maxdepth 1 ! -name lost+found -exec rm -rf {} +
kubectl -n qafas exec -i qafas-backup -- tar -C /data --no-overwrite-dir -xpf - < controlplane-data.tar
```

For the worker, do the same with `statefulset/qafas-worker`, the label `app.kubernetes.io/component=worker` and the claim `state-qafas-worker-0`. On an added cluster they are `statefulset/qafas-worker-worker` and `state-qafas-worker-worker-0`. Stopping the worker destroys its sandboxes; with a storage class it parks them.

If you installed from your own registry, name its `sbx-base` image in the pod, with a pull secret if it needs one.

Keep the archives private: they hold credentials. Also keep the values of the `qafas-tokens` Secret. An install after an uninstall needs them in `tokens.admin`, `tokens.host` and `tokens.secret`.

### Templates on Kubernetes

A template is an image. The worker runs a pod of it and the security scan before it becomes `active`.

From an existing image, nothing to set up:

```sh
curl -s -X POST -H "Authorization: Bearer $SBX_ADMIN_TOKEN" -H 'content-type: application/json' \
  http://127.0.0.1:7800/api/snapshots \
  -d '{"name":"node22","runtime":"vm","source":{"image":"node:22-bookworm"}}'
```

The image needs `/bin/bash`, `sh`, `base64`, coreutils, `grep`, `sed` and `find`. It needs no particular user. It must declare no `VOLUME`: that is a writable mount outside the sandbox's disk limit, and the template fails with its path. A private registry needs `sandbox.imagePullSecret`.

Sandboxes run the template by the digest that was verified. To take a new image behind the same tag, delete the template and create it again.

A template exists per host. A cluster that you add later does not get the templates made before: create it again on the new cluster, with the same request. The hosts that have it answer that it already exists and keep it. Placement only picks a host where the template is `active`. A create that names a host without it answers `409 host "east" does not have template "py312"`.

From a Dockerfile, you need a registry that the build can push to and the nodes can pull from. For `registry.corp.example`:

1. Turn builds on. Read the limits below first.

   ```sh
   helm upgrade qafas oci://ghcr.io/exitcodenihil/charts/qafas --version $V -n qafas --reset-then-reuse-values \
     --set build.enabled=true \
     --set build.registry=registry.corp.example/qafas \
     --set build.pushSecret=registry-push \
     --set build.admissionPolicy=true
   ```

   On an added cluster, name the release `qafas-worker`.

2. Create the push secret in the build namespace. Give the account rights on the template repository only. A `RUN` step can read the secret, so the account must not be able to write the repository of the base image.

   ```sh
   kubectl -n qafas-builds create secret docker-registry registry-push \
     --docker-server=registry.corp.example --docker-username=... --docker-password=...
   ```

3. If the nodes need a login to pull, create a pull secret in `qafas-sandboxes` and set `sandbox.imagePullSecret`.

4. Build.

   ```sh
   curl -s -X POST -H "Authorization: Bearer $SBX_ADMIN_TOKEN" -H 'content-type: application/json' \
     http://127.0.0.1:7800/api/snapshots \
     -d '{"name":"py312","runtime":"vm","source":{"dockerfile":"FROM python:3.12-slim\nRUN pip install --no-cache-dir pytest\n"}}'
   ```

Verify: the template is `active` on each cluster.

```sh
curl -s -H "Authorization: Bearer $SBX_ADMIN_TOKEN" http://127.0.0.1:7800/api/snapshots/py312
```

Notes:

- The dashboard's Templates page does the same. A template is built on every cluster of the `vm` tier; a cluster without build settings shows it in `error`.
- `build.registryPull` is the same registry under the name the nodes use, when it differs. `build.insecure=true` is for a plain HTTP registry; the nodes' runtime must allow it as well.
- A registry with a private CA is not supported for builds: the build Job mounts no CA ([airgap.md](airgap.md#templates)).
- The build has the Dockerfile only: `COPY` and `ADD` of local files fail. At most 90 KiB, 30 minutes, 2 CPUs and 4 GiB.
- Deleting a template leaves its image in the registry.

Limits, before you turn builds on:

- The build namespace is Pod Security `privileged`, and the worker may create Jobs there. **Turn `build.admissionPolicy` on** (Kubernetes 1.30+): without it, whoever takes over the worker can run a privileged pod on a node. The policy also refuses a probe with a `host` of its own and lifecycle hooks, and it checks debug containers added to a running pod. It is a cluster-scoped object, so the install needs that right.
- Build steps are admin-trusted code. They use the cluster's ordinary network, not the egress proxy, and can read the push secret.

### gVisor and Kata

Install the runtime on the nodes and create its `RuntimeClass`. Then name it:

```sh
helm upgrade qafas oci://ghcr.io/exitcodenihil/charts/qafas --version $V -n qafas --reset-then-reuse-values --set sandbox.runtimeClass=gvisor
```

On an added cluster, name the release `qafas-worker`. Sandbox pods then run under that class. The worker and its proxy keep the default. A class that does not exist stops the worker at its network check.

`kubectl -n qafas exec statefulset/qafas-worker -- /usr/bin/qafas doctor` (on an added cluster, `statefulset/qafas-worker-worker`) shows the `vm runtime` line. It judges by the class name (`gvisor`, `runsc` or `kata` in it). gVisor and Kata are not tested on Kubernetes.

### A damaged record

At start, a worker moves a record that it cannot read to `<id>.json.corrupt-<unix seconds>` on its state volume. It keeps the sandbox's volume claim as long as that file is there, so you can still get the files out. The log line `a volume claim of this name is never swept` names the claim.

Copy what you need from the claim with a pod of your own in `qafas-sandboxes`. Then release the claim:

```sh
kubectl -n qafas-sandboxes delete pvc <claim>
```

The moved file stays, and `sbx_state_corrupt_records` counts it. To remove it, open the state volume as in [Back up and restore a cluster](#back-up-and-restore-a-cluster).

### Watch a cluster

These show a cluster that is not healthy. The control plane's metrics are on its `/metrics`; a worker's are on `GET /api/hosts/{id}/metrics`.

| Look at | Unhealthy when |
|---|---|
| `sbxcp_host_connected{host}` | `0`: clients and placement cannot reach the host |
| `sbxcp_tunnel_streams{host,state}`, `sbx_tunnel_seconds_since_stream`, `sbx_tunnel_dial_failures_total` | no parked or active stream; the worker is not ready after 60 s |
| `sbxcp_host_clock_skew_seconds{host}` | over 300 either way: fix NTP |
| `sbxcp_events_restamped_total{host}` | it rises: the clock is wrong, or old events arrive after an outage |
| `sbxcp_events_dropped_total{host}` | it rises: the host sends events that are refused |
| `sbx_state_write_failing` | `1`: the worker cannot write its records |
| `sbx_state_corrupt_records` | over `0`: records were moved aside (below) |
| `sbx_events_overflowed_total` | it rises: the control plane does not take events fast enough, or not at all |
| **Hosts** in the dashboard, `version` in `GET /api/hosts` | the worker's minor version differs from the control plane's |

Log lines of the worker (`kubectl -n qafas logs statefulset/qafas-worker`):

- `no tunnel stream to the control plane is open`
- `waiting for this host id's lease`, `could not renew the lease`, `another worker took this host id's lease`
- `sandbox records cannot be written`, `unreadable sandbox record moved aside`
- `the control plane refuses this host's credentials`, `the control plane says that this host was removed`

Log lines of the control plane: `host clock differs from the control plane`, `worker version differs from the control plane`, `events dropped`, `sandbox stays without an owner`.

A worker that is not ready shows `0/1`. Its readiness probe runs `qafas ready`, which fails with the reason when a tunnel worker has had no stream for 60 s. Its sandboxes keep running.

### Troubleshooting a cluster

| Symptom | Look at |
|---|---|
| the worker restarts, its log says `NetworkPolicy is not enforced` | the network plugin does not enforce NetworkPolicy, or the chart's policies are missing |
| `a sandbox pod cannot reach the egress proxy` | a policy of your own blocks sandbox pods from the worker's port 3128 |
| a create fails with `NetworkPolicy is not enforced for this pod` | the policies were changed or removed: `helm upgrade` puts them back |
| `the NetworkPolicy probe did not run: … cannot pull image` | `image.registry`, `image.tag`, `sandbox.imagePullSecret` |
| `SBX_TOKEN has N characters` | the `secret` key of your tokens needs at least 32 random characters |
| a create fails with `no node can take it` | the cluster has less room than `worker.capacity` plus the warm pods |
| a create fails with `403` and `exceeded quota` | the ResourceQuota of the sandbox namespace (`sandbox.quota`, or one of your own) is full. Warm pods count against it |
| `serve` exits with `pod source addresses are rewritten on this cluster` | the network plugin or a mesh rewrites the source address of pod-to-pod traffic (masquerade): turn that off |
| `egress.deny` `unknown peer` | something that is not one of this worker's sandbox pods used the proxy |
| the worker stays `0/1`, its log says `waiting for this host id's lease` | another worker runs with the same `worker.hostId` (a second release, or a scaled StatefulSet): remove it |
| `the worker's Role needs get, create and update on leases.coordination.k8s.io` | the Role is older than the image: upgrade the chart |
| the worker stays `0/1`, its log says `no tunnel stream to the control plane is open` | the control plane's URL, the CA, or a proxy that blocks the `qafas-tunnel/1` upgrade |
| `sbx` says `folder uploaded as a copy: changes are not copied back (use --pull)` | expected on Kubernetes and on `remote` ([Get the changes back](#get-the-changes-back)) |
| `stop needs a storage class on this cluster` | set `sandbox.storageClass` |
| `volume claim …: its qafas.dev/pod annotation was changed, or written with another worker token` | see Stop and start: restore the earlier secret, or copy the files out and delete the claim |
| a template is in `error` with `the image adds a writable volume at …` | use an image whose Dockerfile has no `VOLUME` |
| a preview does not open | port 7801 is not reachable: forward or route it, and set `controlplane.previewUrl` behind a proxy |
| a template is in `error` with `it needs /bin/bash, sh and coreutils` | the image is too small for a sandbox |
| a Dockerfile template says `this cluster does not build Dockerfile templates` | set `build.enabled` and `build.registry` |
| `the build Job has no pod` | the build namespace must be Pod Security `privileged` and have quota |
| `… is not under a workspace root of this cluster` | work under a root, or add yours to `sandbox.workspaceRoots` |
| `host "east" is not connected` (`503` on create; `502 host east is not connected` on a sandbox) | the worker's log (`tunnel stream lost`, `tunnel refused`): the URL, the CA, a proxy that blocks the upgrade |
| `409 host "east" does not serve the vm runtime` | the create asks for a runtime that this host does not offer: change it, or do not name the host |
| `503 host "east" does not have 4 cpus / 4096 MiB free (it has …)` | destroy sandboxes there, ask for a smaller size, or raise `worker.capacity` |
| `503` `… cannot start this sandbox: it needs …`, or `the host has no room to start this sandbox` | the same, for a stopped sandbox |
| `409 no host is large enough for this size` | no registered host has that much capacity at all: ask for a smaller size, or raise `worker.capacity` |
| `503 host "east" has no room for this size` (API keys) | the same as `does not have … free` |
| `409 host "east" does not have template "py312"` | create the template again |
| `502 the sandbox ran out of memory and was stopped`, with a `resource.limit` alert | the pod hit its memory limit and the cluster killed it whole: use a larger size. With a storage class the files are kept |
| `the sandbox request failed (request <id>)` | the worker failed the request: the control plane's log has its reply under the id |
| `pod … is stuck on a node that does not answer` | the node is down and a forced delete did not remove the pod: delete the pod, or bring the node back |
| `sandbox records cannot be written` in the worker's log; `the sandbox record cannot be written to the state directory` on create | the state volume is full or broken: free space or enlarge it |
| `unreadable sandbox record moved aside` | a record on the state volume is damaged ([A damaged record](#a-damaged-record)) |
| `sandbox records are unreadable; no volume claim is swept` | the worker cannot read its records directory: check the state volume, then restart the worker |
| `the control plane refuses this host's credentials` | a `401`, a `403` or a `410` that is not the control plane's: a proxy, a WAF or an ingress answers in front of the control plane, or its database is older than the join. Sandboxes keep running |
| `joining failed` in the worker's log | the token was used or has expired: make a new one. The worker retries other errors for 5 minutes |
