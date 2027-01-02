import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { proportional, pixel } from "@astryxdesign/core/Table";
import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { useImperativeAlertDialog } from "@astryxdesign/core/AlertDialog";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { Page, ErrorState } from "../components/Page";
import { SkeletonTable, useTableTools, Ago, Muted } from "../components/tables";
import { AddClusterDrawer } from "../components/AddClusterDrawer";
import { IconPlus, IconTrash } from "../components/icons";
import { CodeBlock, DataTable, EmptyState, Notice, SearchField, Section, StatusDot, Tag, Tags, Toolbar } from "../ui";
import { api, ApiError } from "../lib/api";
import { runtimeLabelFor } from "../lib/types";
import type { Host, HostCaps, JoinToken } from "../lib/types";
import { formatMiB, ttlLabel } from "../lib/format";
import { useHealth } from "../lib/useHealth";

const UNINSTALL_CMD = "helm uninstall qafas-worker --namespace qafas";

/** Compact chip list from `Host.caps` (v4c: what `qafas doctor` found on the
 * machine) — only what's present/true, so a host with nothing enabled shows "—". */
function capsChips(caps?: HostCaps): string[] {
  if (!caps) return [];
  const chips: string[] = [];
  if (caps.kvm) chips.push("KVM");
  if (caps.firecracker) chips.push("Firecracker");
  if (caps.podman) chips.push("podman");
  if (caps.kubernetes) chips.push("Kubernetes");
  if (caps.process_sandbox) chips.push("process sandbox");
  if (caps.bpftrace) chips.push("bpftrace");
  if (caps.hugepages_mib) chips.push(`huge pages ${Math.round(caps.hugepages_mib / 1024)} GiB`);
  if (caps.cpus || caps.mem_mib) chips.push(`${caps.cpus} cpu × ${Math.round(caps.mem_mib / 1024)} GiB`);
  return chips;
}

const majorMinor = (v: string) => v.replace(/^v/, "").split(".").slice(0, 2).join(".");

function BackendCell({ host }: { host: Host }) {
  const server = useHealth().data?.version;
  const differs = !!host.version && !!server && majorMinor(host.version) !== majorMinor(server);
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 4, alignItems: "flex-start" }}>
      <Muted>{host.backend}</Muted>
      {host.version &&
        (differs ? (
          <Tag tone="warning" title={`The control plane runs ${server}; upgrade them to the same minor version.`}>{`v${host.version}`}</Tag>
        ) : (
          <Muted>{`v${host.version}`}</Muted>
        ))}
    </div>
  );
}

function ConnectionCell({ host }: { host: Host }) {
  const skew = host.clock_skew_secs;
  const streams = host.tunnel_streams;
  const status = (
    <StatusDot
      tone={host.connected ? "ready" : "muted"}
      muted={!host.connected}
      label={host.connected ? "connected" : "not connected"}
    />
  );
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 4, alignItems: "flex-start" }}>
      {streams ? (
        <Tooltip content={`Tunnel streams: ${streams.parked} parked, ${streams.active} active`}>
          <span>{status}</span>
        </Tooltip>
      ) : (
        status
      )}
      <Muted>{host.connection}</Muted>
      {skew !== undefined && Math.abs(skew) > 300 && (
        <Tooltip content="Events from this host may be mis-timed. Check NTP on the host and the control plane.">
          <span>
            <Tag tone="warning">{`clock off by ${Math.abs(skew)} s`}</Tag>
          </span>
        </Tooltip>
      )}
    </div>
  );
}

const columns = [
  {
    key: "id",
    header: "Host",
    width: proportional(1, { minWidth: 130 }),
    sortable: true,
    renderCell: (h: Host) => (
      <span className="mono sbx-truncate" style={{ fontSize: 13 }}>
        {h.id}
      </span>
    ),
  },
  { key: "backend", header: "Backend", width: pixel(110), renderCell: (h: Host) => <BackendCell host={h} /> },
  {
    key: "connection",
    header: "Connection",
    width: pixel(150),
    renderCell: (h: Host) => (h.connection ? <ConnectionCell host={h} /> : <Muted>—</Muted>),
  },
  {
    key: "tiers",
    header: (
      <Tooltip content="Runtimes are what the daemon is configured to serve within its capabilities (SBX_TIERS).">
        <span>Runtimes</span>
      </Tooltip>
    ),
    width: proportional(1.3, { minWidth: 190 }),
    renderCell: (h: Host) => {
      const tiers = h.tiers ?? [];
      const label = (t: string) => runtimeLabelFor(t, h.backend);
      const extra = (h.caps?.supported ?? []).filter((s) => !tiers.includes(s));
      return (
        <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
          {tiers.length === 0 ? (
            <Muted>—</Muted>
          ) : (
            <Tags nowrap>
              {tiers.map((t) => (
                <Tag key={t} title={t}>{label(t)}</Tag>
              ))}
            </Tags>
          )}
          {extra.length > 0 && <Muted>{`could also serve: ${extra.map(label).join(", ")}`}</Muted>}
        </div>
      );
    },
  },
  {
    key: "committed",
    header: (
      <Tooltip content="Σ limits of live sandboxes on this host vs its capabilities (§3a v5).">
        <span>Committed</span>
      </Tooltip>
    ),
    width: pixel(170),
    renderCell: (h: Host) => {
      const c = h.committed;
      const caps = h.caps;
      if (!c || !caps || (!caps.cpus && !caps.mem_mib)) return <Muted>—</Muted>;
      const cpuPct = caps.cpus ? (c.cpus / caps.cpus) * 100 : 0;
      const memPct = caps.mem_mib ? (c.mem_mib / caps.mem_mib) * 100 : 0;
      const line = (label: string, pct: number) => (
        <>
          <span className="mono sbx-truncate" style={{ fontSize: 11.5, color: "var(--color-text-secondary)" }}>
            {label}
          </span>
          <div className="sbx-committed-bar">
            <span className="sbx-committed-fill" data-warn={pct >= 90} style={{ width: `${Math.min(100, pct)}%` }} />
          </div>
        </>
      );
      return (
        <div className="sbx-committed">
          {line(`${c.cpus} / ${caps.cpus} cpu`, cpuPct)}
          {line(`${formatMiB(c.mem_mib)} / ${formatMiB(caps.mem_mib)}`, memPct)}
        </div>
      );
    },
  },
  {
    key: "caps",
    header: "Capabilities",
    width: proportional(1.8, { minWidth: 240 }),
    renderCell: (h: Host) => {
      const chips = capsChips(h.caps);
      return chips.length === 0 ? (
        <Muted>—</Muted>
      ) : (
        <Tags>
          {chips.map((c) => (
            <Tag key={c}>{c}</Tag>
          ))}
        </Tags>
      );
    },
  },
  {
    key: "url",
    header: "Endpoint",
    width: proportional(1.2, { minWidth: 160 }),
    renderCell: (h: Host) => (
      <span className="mono sbx-truncate" style={{ fontSize: 12, color: "var(--color-text-secondary)" }} title={h.url}>
        {h.url}
      </span>
    ),
  },
  {
    key: "pool",
    header: "Pool warm / target",
    width: proportional(1, { minWidth: 160 }),
    renderCell: (h: Host) => {
      const summary = Object.entries(h.pool)
        .map(([key, val]) => `${key}: ${val.warm}/${val.target}`)
        .join(" · ");
      return summary ? (
        <span className="mono sbx-truncate" style={{ fontSize: 12 }} title={summary}>
          {summary}
        </span>
      ) : (
        <Muted>—</Muted>
      );
    },
  },
  {
    key: "last_seen",
    header: "Last seen",
    width: pixel(96),
    sortable: true,
    renderCell: (h: Host) => <Ago value={h.last_seen} />,
  },
];

export default function HostsPage() {
  const qc = useQueryClient();
  const alertDialog = useImperativeAlertDialog();
  const [addOpen, setAddOpen] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [uninstall, setUninstall] = useState<string | null>(null);
  const query = useQuery({
    queryKey: ["hosts"],
    queryFn: () => api.get<Host[]>("/api/hosts"),
    refetchInterval: 5_000,
  });
  const tokens = useQuery({
    queryKey: ["join-tokens"],
    queryFn: () => api.get<JoinToken[]>("/api/hosts/join-tokens"),
    refetchInterval: 5_000,
    retry: false,
  });
  const table = useTableTools(query.data, { search: (h) => `${h.id} ${h.backend} ${h.url}` });

  const remove = async (path: string, id: string) => {
    setActionError(null);
    try {
      await api.del(path);
      return true;
    } catch (err) {
      setActionError(`${id}: ${err instanceof ApiError ? err.message : "request failed"}`);
      return false;
    } finally {
      void qc.invalidateQueries({ queryKey: ["hosts"] });
      void qc.invalidateQueries({ queryKey: ["join-tokens"] });
    }
  };

  const confirmRemove = (h: Host) => {
    const cluster = h.backend === "kubernetes" && h.joined;
    alertDialog.show({
      title: `Remove ${h.id}?`,
      description: cluster
        ? `Its sandboxes are marked destroyed and its access is revoked. To finish, run this on the cluster: ${UNINSTALL_CMD}`
        : h.joined
          ? "Its sandboxes are marked destroyed and its access is revoked."
          : "Its sandboxes are marked destroyed. It uses the shared host token, so stop its daemon too or it can register again.",
      actionLabel: "Remove",
      onAction: async () => {
        setUninstall(null);
        if (await remove(`/api/hosts/${encodeURIComponent(h.id)}`, h.id)) {
          if (cluster) setUninstall(h.id);
        }
        alertDialog.hide();
      },
    });
  };

  const rowColumns = [
    ...columns,
    {
      key: "actions",
      header: "",
      width: pixel(72),
      align: "end" as const,
      resizable: false,
      renderCell: (h: Host) => (
        <MoreMenu label={`Actions for ${h.id}`} items={[{ label: "Remove", icon: IconTrash, onClick: () => confirmRemove(h) }]} />
      ),
    },
  ];

  const addButton = <Button label="Add cluster" icon={<IconPlus width={16} height={16} />} onClick={() => setAddOpen(true)} />;

  return (
    <Page title="Hosts" description="The qafas daemons this control plane places sandboxes on." action={addButton}>
      <div className="sbx-stack-16">
        {actionError && <ErrorState error={new Error(actionError)} onRetry={() => setActionError(null)} />}
        {uninstall && (
          <>
            <Notice title={`${uninstall} removed`}>Run this on that cluster to uninstall its worker.</Notice>
            <CodeBlock code={UNINSTALL_CMD} language="bash" />
          </>
        )}

        <Toolbar>
          <SearchField value={table.query} onChange={table.setQuery} placeholder="Search hosts…" />
        </Toolbar>

        {query.isLoading && <SkeletonTable columns={rowColumns} />}
        {query.error && <ErrorState error={query.error} onRetry={() => query.refetch()} />}
        {query.data && query.data.length === 0 && (
          <EmptyState
            title="No hosts registered"
            description="A qafas host registers itself with the control plane on startup."
            actions={addButton}
          />
        )}
        {query.data && query.data.length > 0 && (
          <DataTable data={table.rows} idKey="id" plugins={table.plugins} empty="No hosts match this search." columns={rowColumns} textOverflow="wrap" />
        )}

        {!!tokens.data?.length && (
          <Section title="Pending" description="Clusters that have a join command but have not connected yet.">
            <DataTable
              data={tokens.data}
              idKey="host_id"
              columns={[
                {
                  key: "host_id",
                  header: "Name",
                  width: proportional(1),
                  renderCell: (t: JoinToken) => (
                    <div className="sbx-row">
                      <span className="mono sbx-truncate" style={{ fontSize: 13 }}>{t.host_id}</span>
                      {t.tiers && t.tiers.join() !== "vm" && <Muted>{t.tiers.join(", ")}</Muted>}
                    </div>
                  ),
                },
                {
                  key: "state",
                  header: "State",
                  width: proportional(1),
                  renderCell: (t: JoinToken) => (
                    <Muted>{t.state === "joined" ? "joined, not registered yet" : "waiting for the cluster"}</Muted>
                  ),
                },
                {
                  key: "expires_at",
                  header: "Expires in",
                  width: pixel(120),
                  renderCell: (t: JoinToken) => (
                    <Muted>{t.state === "joined" ? "—" : ttlLabel((Date.parse(t.expires_at) - tokens.dataUpdatedAt) / 1000)}</Muted>
                  ),
                },
                {
                  key: "actions",
                  header: "",
                  width: pixel(100),
                  align: "end" as const,
                  renderCell: (t: JoinToken) => (
                    <Button
                      label="Cancel"
                      size="sm"
                      variant="ghost"
                      onClick={() => void remove(`/api/hosts/join-tokens/${encodeURIComponent(t.host_id)}`, t.host_id)}
                    />
                  ),
                },
              ]}
            />
          </Section>
        )}
      </div>
      {alertDialog.element}
      <AddClusterDrawer isOpen={addOpen} onOpenChange={setAddOpen} />
    </Page>
  );
}
