# Qafas on Kubernetes

The chart installs the Qafas control plane with its dashboard, and a worker that runs each sandbox as a pod.

## Get the chart

Each release attaches `qafas-chart-<version>.tgz` and pushes the same chart to the OCI registry:

```sh
helm install qafas oci://ghcr.io/exitcodenihil/charts/qafas --version <version> -n qafas --create-namespace
# or, from the release archive:
helm install qafas https://github.com/exitcodenihil/qafas-sandbox/releases/download/v<version>/qafas-chart-<version>.tgz -n qafas --create-namespace
```

From a checkout, use `helm install qafas deploy/helm/qafas -n qafas --create-namespace`.

The chart needs Helm 3.14 or later to upgrade with `--reset-then-reuse-values`.

## Install on one cluster (control plane and worker)

```sh
helm install qafas oci://ghcr.io/exitcodenihil/charts/qafas -n qafas --create-namespace
kubectl -n qafas port-forward svc/qafas-controlplane 7800:7800 7801:7801     # 7801: sandbox previews
```

The dashboard is at http://127.0.0.1:7800. The admin token is in the `qafas-tokens` Secret (`admin` key); `NOTES.txt` shows the command.

Do not scale the worker StatefulSet above one replica. One worker serves one host id and holds a Lease for it; a second one only waits.

The cluster's network plugin must enforce NetworkPolicy. The worker checks this at start and exits if sandboxes can reach it.

Sandbox previews are served on port 7801. The control plane Service exposes it as `qafas-controlplane` port 7801. Set `controlplane.previewUrl` to the URL browsers use for that port when it is not port 7801 on the host of `controlplane.publicUrl`, or of the request when that is empty (for example behind a proxy or a NodePort). `controlplane.service.previewNodePort` sets the NodePort for it.

## Add a cluster with the worker only

Create the join token in the dashboard (Hosts, Add cluster), then on the new cluster:

```sh
helm install qafas-worker oci://ghcr.io/exitcodenihil/charts/qafas -n qafas --create-namespace \
  --set controlplane.enabled=false \
  --set worker.hostId=east \
  --set worker.controlPlaneUrl=https://qafas.example.com \
  --set worker.joinToken=qjt_...
```

Use the release name `qafas-worker`, as the dashboard's command does. The StatefulSet is then `qafas-worker-worker`, and `helm upgrade` and `helm uninstall` name `qafas-worker`.

The worker dials out to the control plane, so the new cluster needs no inbound route. The join token works once and expires after one hour. A worker-only install creates no tokens Secret, because the join token replaces the shared tokens.

## Templates built in the cluster (off by default)

`build.enabled=true` lets a Dockerfile template build run as a rootless BuildKit Job that pushes to `build.registry`. It needs a registry the cluster's nodes can pull from (`build.registryPull`), a push Secret (`build.pushSecret`) for a private registry, and a dedicated build namespace. Its namespace is `<release namespace>-builds` unless `build.namespace` is set. The build namespace is labelled Pod Security `privileged`, because rootless BuildKit needs it.

## Main values

| Value | Default | Purpose |
|---|---|---|
| `image.registry` | `ghcr.io/exitcodenihil/qafas-sandbox` | Image registry and owner path |
| `image.tag` | appVersion | Tag for all images (quote it: `"1.10"`) |
| `controlplane.enabled` | `true` | Install the control plane |
| `controlplane.publicUrl` | `""` | URL clients reach |
| `controlplane.previewUrl` | `""` | URL browsers use for the preview port 7801 |
| `controlplane.service.type` | `ClusterIP` | Service type |
| `controlplane.service.nodePort`, `previewNodePort` | `""` | NodePorts, with NodePort or LoadBalancer |
| `controlplane.extraEnv`, `worker.extraEnv` | `[]` | More environment variables for the control plane or the worker |
| `controlplane.persistence.size` | `20Gi` | Database volume of a new install; an existing claim keeps its size |
| `controlplane.resources`, `worker.resources` | requests only | `100m`/`256Mi` and `200m`/`256Mi`; set limits for your fleet |
| `worker.enabled` | `true` | Install the worker |
| `worker.hostId` | release name | Host id in the dashboard |
| `worker.controlPlaneUrl` | `""` | Control plane URL (required without the control plane); a trailing `/` is removed |
| `worker.joinToken` | `""` | One-time token for a worker-only cluster |
| `worker.caSecret.name`, `key` | `""`, `ca.crt` | Private CA for the control plane URL, mounted at `/etc/qafas/ca` |
| `worker.capacity.cpus`, `memMib` | `4`, `8192` | Capacity offered to sandboxes; `cpus` is a whole number of 1 or more |
| `worker.poolSize`, `tunnelIdle` | `2`, `4` | Warm sandboxes; idle outbound tunnel connections (1 to 16) |
| `sandbox.namespace` | `<release namespace>-sandboxes` | Namespace for sandbox pods; must be a dedicated namespace, not the release namespace |
| `sandbox.storageClass` | `""` | PVC per sandbox; enables stop and start (without it, stop is not supported) |
| `sandbox.runtimeClass` | `""` | runtimeClassName for sandbox pods |
| `sandbox.imagePullSecret` | `""` | Pull secret for sandbox images (create it in the sandbox namespace) |
| `sandbox.cpuRequestPercent` | `100` | CPU request as a percent of the limit |
| `sandbox.quota.enabled`, `hard` | `false`, `{}` | ResourceQuota for the sandbox namespace |
| `build.enabled`, `registry`, `pushSecret` | `false`, `""`, `""` | Template builds in the cluster (see above) |
| `tokens.existingSecret` | `""` | Your own Secret with `admin`, `host` and `secret` keys |
| `egress.policy` | `""` | egress.json as a string or a map; empty uses the chart's copy of `policy/egress.json` |

See `values.yaml` for every value.

## Notes

- Both pods set `fsGroupChangePolicy: OnRootMismatch` and have a start-up probe of up to 10 minutes.
- The worker's Role in the sandbox namespace includes `get`, `create` and `update` on `leases`.
- `build.admissionPolicy` also refuses a probe with a `host` of its own and lifecycle hooks in the build namespace, and checks debug containers added to a running pod.
- `helm template` cannot read an existing claim. To upgrade a control plane with a smaller claim from a GitOps tool, set `controlplane.persistence.size` to that size.
- Changing `worker.joinToken` restarts the worker. Changing any `tokens.*` value restarts the control plane and the worker.
- `worker.persistence.*` and `controlplane.persistence.*` are install-time only: an upgrade cannot resize or re-class the PVCs.
- The sandbox namespace must be a dedicated namespace. The chart refuses to render when it equals the release namespace, because the deny-all policy would cut off the control plane and the worker.
- A worker without the control plane needs `worker.joinToken`, `tokens.existingSecret`, or both `tokens.host` and `tokens.secret`.
- Generated tokens are kept across upgrades with `lookup`. `helm template` (GitOps tools such as Argo CD or Flux) never sees them, so those tools must set `tokens.existingSecret`.
- Quote `image.tag` in values files (`"1.10"`): YAML reads `1.10` as `1.1`.
