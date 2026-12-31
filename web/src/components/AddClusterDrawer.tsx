import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { TextInput } from "@astryxdesign/core/TextInput";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { Button } from "@astryxdesign/core/Button";
import { Banner } from "@astryxdesign/core/Banner";
import { CodeBlock } from "../ui";
import { Drawer } from "./Drawer";
import { api } from "../lib/api";
import { useHealth } from "../lib/useHealth";
import type { JoinTokenCreated } from "../lib/types";

const HOST_ID_RE = /^[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?$/;
const HOST_ID_HELP = "1 to 63 lowercase letters, digits, . _ -, starting and ending with a letter or digit.";

// The address goes unquoted into a shell command.
const URL_RE = /^https?:\/\/[A-Za-z0-9._~:\/\[\]-]+$/;

const LOOPBACK_RE = /^(localhost|127(\.\d+){3}|\[::1\]|0\.0\.0\.0)$/;

function isLoopback(address: string) {
  try {
    return LOOPBACK_RE.test(new URL(address.trim()).hostname);
  } catch {
    return false;
  }
}

type Created = { command: string; expiresAt: string };

export function AddClusterDrawer({ isOpen, onOpenChange }: { isOpen: boolean; onOpenChange: (open: boolean) => void }) {
  const qc = useQueryClient();
  const version = useHealth().data?.version;

  const [name, setName] = useState("");
  const [cpus, setCpus] = useState<number | null>(4);
  const [memMib, setMemMib] = useState<number | null>(8192);
  const [address, setAddress] = useState(() => window.location.origin);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [created, setCreated] = useState<Created | null>(null);

  const close = () => {
    onOpenChange(false);
    setName("");
    setErrors({});
    setSubmitError(null);
    setCreated(null);
  };

  const submit = async () => {
    const url = address.trim().replace(/\/+$/, "");
    const next: Record<string, string> = {};
    if (!HOST_ID_RE.test(name)) next.name = HOST_ID_HELP;
    if (!cpus || cpus < 1) next.cpus = "Required.";
    if (!memMib || memMib < 1) next.mem = "Required.";
    if (!URL_RE.test(url)) next.address = "An http or https URL.";
    setErrors(next);
    if (Object.keys(next).length) return;

    setSubmitting(true);
    setSubmitError(null);
    try {
      const res = await api.post<JoinTokenCreated>("/api/hosts/join-tokens", { host_id: name });
      const command = [
        `helm install qafas-worker oci://ghcr.io/exitcodenihil/charts/qafas${version ? ` --version ${version}` : ""}`,
        "--namespace qafas --create-namespace",
        "--set controlplane.enabled=false",
        `--set worker.hostId=${res.host_id}`,
        `--set worker.controlPlaneUrl=${url}`,
        `--set worker.joinToken=${res.join_token}`,
        `--set worker.capacity.cpus=${cpus} --set worker.capacity.memMib=${memMib}`,
      ].join(" \\\n  ");
      setCreated({ command, expiresAt: res.expires_at });
      void qc.invalidateQueries({ queryKey: ["join-tokens"] });
    } catch (err) {
      setSubmitError(err instanceof Error ? err.message : "Request failed");
    } finally {
      setSubmitting(false);
    }
  };

  const status = (key: string) => (errors[key] ? { type: "error" as const, message: errors[key] } : undefined);
  const addressStatus =
    status("address") ??
    (isLoopback(address)
      ? { type: "warning" as const, message: "A new cluster cannot reach this address. Enter the address of the control plane as the new cluster sees it." }
      : undefined);

  return (
    <Drawer
      isOpen={isOpen}
      onOpenChange={(open) => (open ? onOpenChange(open) : close())}
      title="Add cluster"
      footer={
        created ? (
          <Button label="Done" onClick={close} />
        ) : (
          <>
            <Button label="Cancel" variant="secondary" onClick={close} />
            <Button label="Create command" onClick={submit} isLoading={submitting} />
          </>
        )
      }
    >
      {created ? (
        <>
          <Banner status="warning" title="Run it once on the new cluster" description="The command is not shown again." />
          <CodeBlock code={created.command} language="bash" />
          <span className="sbx-field-help">
            {`The token works once and expires at ${new Date(created.expiresAt).toLocaleString()}. The cluster appears in the list when its worker connects.`}
          </span>
          <span className="sbx-field-help">
            The cluster needs Helm 3.14 or later, a network plugin that enforces NetworkPolicy, and outbound access to this address.
          </span>
          <span className="sbx-field-help">
            If the install fails or the token was used: the same command with helm upgrade instead of helm install, after a new token.
          </span>
        </>
      ) : (
        <>
          {submitError && <Banner status="error" title="Couldn't create the join token" description={submitError} />}
          <TextInput label="Name" value={name} onChange={setName} placeholder="east" description="The host id." isRequired status={status("name")} width="100%" />
          <NumberInput label="CPUs the cluster offers" value={cpus} onChange={setCpus} min={1} isIntegerOnly status={status("cpus")} width="100%" />
          <NumberInput label="Memory the cluster offers (MiB)" value={memMib} onChange={setMemMib} min={1} isIntegerOnly status={status("mem")} width="100%" />
          <TextInput
            label="Control plane address as the new cluster sees it"
            value={address}
            onChange={setAddress}
            status={addressStatus}
            width="100%"
          />
        </>
      )}
    </Drawer>
  );
}
