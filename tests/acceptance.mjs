// Usage: node tests/acceptance.mjs <control_plane_url> <admin_token|api_key> [--host <id>]... [--skip a,b] [--only a,b] [--templates] [--workspace <dir>] [--json]
// Exit 0: all checks passed. 1: a check failed. 2: usage error. Self-signed hosts need NODE_EXTRA_CA_CERTS.
import { createHash, randomBytes } from "node:crypto";

const CHECKS = ["fleet", "create-exec", "workspace", "egress", "events", "event-stream-close", "limits", "concurrency", "preview", "stop-start", "template", "isolation", "named-host-errors", "api-key", "cleanup"];
const RUN = `acceptance-${randomBytes(4).toString("hex")}`;
const usage = (msg) => {
  console.error(`${msg}\nusage: node tests/acceptance.mjs <control_plane_url> <admin_token|admin_api_key> [--host <id>]... [--skip a,b] [--only a,b] [--templates] [--workspace <dir>] [--json]`);
  process.exit(2);
};

const opt = { hosts: [], skip: [], only: [] };
const positional = [];
const argv = process.argv.slice(2);
while (argv.length) {
  const a = argv.shift();
  const value = () => argv.shift() ?? usage(`${a} needs a value`);
  if (a === "--host") opt.hosts.push(value());
  else if (a === "--skip") opt.skip.push(...value().split(","));
  else if (a === "--only") opt.only.push(...value().split(","));
  else if (a === "--workspace") opt.workspace = value().replace(/\/+$/, "");
  else if (a === "--templates") opt.templates = true;
  else if (a === "--json") opt.json = true;
  else if (a.startsWith("--")) usage(`unknown option ${a}`);
  else positional.push(a);
}
const [rawUrl, argToken] = positional;
const adminToken = argToken || process.env.SBX_API_KEY;
if (!rawUrl || !adminToken || positional.length > 2) usage("need a control plane url and a token");
const unknown = [...opt.skip, ...opt.only].filter((n) => !CHECKS.includes(n));
if (unknown.length) usage(`unknown check ${unknown.join(", ")}; checks: ${CHECKS.join(", ")}`);
const cp = rawUrl.replace(/\/+$/, "");

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const clip = (v, n = 300) => {
  const s = (typeof v === "string" ? v : JSON.stringify(v) ?? String(v)).replace(/\s+/g, " ").trim();
  return s.length > n ? `${s.slice(0, n)}...` : s;
};
class Skip extends Error {}
class Fail extends Error {
  constructor(expected, seen) {
    super(`expected ${expected}; seen ${clip(seen)}`);
    Object.assign(this, { expected, seen: clip(seen) });
  }
}
const expect = (cond, expected, seen) => { if (!cond) throw new Fail(expected, seen); };
function collect() {
  const misses = [];
  return {
    want: (cond, expected, seen) => { if (!cond) misses.push(new Fail(expected, seen)); },
    done(context = []) {
      if (!misses.length) return;
      const e = new Fail(misses.map((m) => m.expected).join(" | "), misses.map((m) => m.seen).join(" | "));
      e.message = [...misses.map((m) => m.message), ...context].join("; ");
      throw e;
    },
  };
}
const within = (promise, ms) => new Promise((res) => {
  const timer = setTimeout(res, ms, null);
  promise.then((v) => { clearTimeout(timer); res(v); });
});
const mentions = (text, id) => new RegExp(`(?<![a-z0-9._-])${id.replaceAll(".", "\\.")}(?![a-z0-9_-])`, "i").test(text);
const skip = (why) => { throw new Skip(why); };

async function req(url, { method = "GET", token = adminToken, json, body, headers = {}, timeout = 30000, redirect = "follow" } = {}) {
  const h = { ...headers };
  if (token) h.Authorization = `Bearer ${token}`;
  if (json !== undefined) { h["content-type"] = "application/json"; body = JSON.stringify(json); }
  try {
    const r = await fetch(url, { method, headers: h, body, redirect, signal: AbortSignal.timeout(timeout) });
    const buf = Buffer.from(await r.arrayBuffer());
    const text = buf.toString();
    let data = null;
    try { data = JSON.parse(text); } catch {}
    return { status: r.status, headers: r.headers, buf, text, data };
  } catch (e) {
    throw new Fail(`an answer from ${method} ${url}`, e.cause?.code ?? e.cause?.message ?? e.message);
  }
}
const api = (path, o) => req(`${cp}${path}`, o);

const made = new Set(), templates = new Set(), keys = new Set(), creating = new Set();
let stopping = null;

async function destroy(id) {
  const r = await api(`/api/sandboxes/${id}`, { method: "DELETE", timeout: 90000 });
  expect([200, 204, 404].includes(r.status), `DELETE of ${id} to answer 204`, `${r.status} ${r.text}`);
}

function scope(host, tier) {
  const own = [];
  return {
    async create(extra = {}, onHost = host) {
      if (stopping) skip("interrupted");
      const body = { host_id: onHost.id, isolation: tier ?? tierOf(onHost), pi_session: RUN, ...(extra.limits ? {} : { size: "micro" }), ...extra };
      const send = () => api("/api/sandboxes", { method: "POST", json: body, timeout: 180000 });
      const pending = (async () => {
        let r = await send();
        // SBX_SIZES can remove the "micro" size.
        if (r.status === 400 && body.size && /size/i.test(r.text)) { delete body.size; r = await send(); }
        if (r.status === 201 && r.data?.id) { made.add(r.data.id); own.push(r.data.id); }
        return r;
      })();
      creating.add(pending);
      const r = await pending.finally(() => creating.delete(pending));
      expect(r.status === 201 && r.data?.id && r.data.token && r.data.endpoint, "create to answer 201 with id, token and endpoint", `${r.status} ${r.text}`);
      return r.data;
    },
    async close() {
      const done = await Promise.allSettled(own.map(destroy));
      const bad = done.find((d) => d.status === "rejected");
      if (bad) throw bad.reason;
    },
  };
}

async function exec(sb, cmd, { timeout_ms = 30000, headers } = {}) {
  const r = await req(`${sb.endpoint}/exec`, { method: "POST", token: sb.token, json: { cmd, timeout_ms }, headers, timeout: timeout_ms + 60000 });
  expect(r.status === 200 && r.data, `exec of "${clip(cmd, 60)}" to answer 200`, `${r.status} ${r.text}`);
  return r.data;
}
const out = (r) => `exit=${r.exit}${r.signal ? ` signal=${r.signal}` : ""} ${r.stdout} ${r.stderr}`;
async function run(sb, cmd, o) {
  const r = await exec(sb, cmd, o);
  expect(r.exit === 0, `"${clip(cmd, 80)}" to exit 0`, out(r));
  return r.stdout.trim();
}
const has = async (sb, tool) => (await exec(sb, `command -v ${tool}`)).exit === 0;
const need = async (sb, tool) => (await has(sb, tool)) || skip(`no ${tool} in this sandbox`);
const quote = (s) => `'${s.replaceAll("'", `'\\''`)}'`;

function stream(sb) {
  const ws = new WebSocket(`${sb.endpoint.replace(/\/agent$/, "").replace(/^http/, "ws")}/events/ws`, { headers: { Authorization: `Bearer ${sb.token}` } });
  const got = [];
  ws.onmessage = (m) => { try { got.push(JSON.parse(m.data)); } catch {} };
  const opened = new Promise((res) => { ws.onopen = () => res(true); ws.onerror = () => res(false); });
  const closed = new Promise((res) => { ws.onclose = res; });
  return { ws, got, closed, open: async (ms) => (await within(opened, ms)) === true };
}

async function eventsOf(id, done, ms = 20000) {
  const until = Date.now() + ms;
  for (;;) {
    const r = await api(`/api/sandboxes/${id}/events?limit=500`);
    expect(r.status === 200, "the sandbox's events to answer 200", `${r.status} ${r.text}`);
    const list = r.data?.events ?? r.data ?? [];
    if (done(list) || Date.now() > until) return list;
    await sleep(500);
  }
}

function egressNames(host) {
  const allow = host.policy?.egress?.allow ?? [];
  const globs = allow.map((g) => new RegExp(`^${g.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".")}$`, "i"));
  const listed = (n) => globs.some((g) => g.test(n));
  const exact = allow.filter((n) => !/[*?]/.test(n) && /[a-z]/i.test(n));
  if (listed("example.com")) exact.unshift("example.com");
  // The proxy refuses an unlisted name before DNS lookup, so this works air-gapped.
  return { allowed: [...new Set(exact)].slice(0, 4), denied: ["denied.acceptance.invalid"].find((n) => !listed(n)) };
}
const status = async (sb, url, format, extra = "") => (await exec(sb, `curl ${extra} -s -m 15 -o /dev/null -w '${format}' ${quote(url)}`)).stdout.trim();

async function checkProxy(sb, { allowed, denied }) {
  let reached = null;
  const seen = [];
  for (const name of allowed) {
    const [connect, code] = (await status(sb, `https://${name}/`, "%{http_connect} %{http_code}")).split(" ");
    seen.push(`${name} CONNECT=${connect} HTTP=${code}`);
    if (connect === "200" && code !== "000") { reached = name; break; }
  }
  expect(reached || !allowed.length, "an allowed name to answer through the proxy", seen.join(", "));
  if (denied) {
    const connect = await status(sb, `https://${denied}/`, "%{http_connect}");
    expect(connect === "403", `the proxy to answer 403 to the unlisted name ${denied}`, `CONNECT=${connect}`);
  }
  return reached;
}

const results = [];
const say = (line) => (opt.json ? console.error(line) : console.log(line));
const wanted = (name) => !opt.only.length || opt.only.includes(name) || name === "cleanup";

async function check(name, host, fn, { tier, info } = {}) {
  if (stopping || !wanted(name)) return;
  const t0 = Date.now();
  const res = { check: name, host: host?.id ?? "-", status: "ok" };
  const s = scope(host, tier);
  try {
    if (opt.skip.includes(name)) skip("--skip");
    res.detail = await fn(s);
  } catch (e) {
    res.status = e instanceof Skip ? "skip" : "FAIL";
    res.detail = e instanceof Skip || e instanceof Fail ? e.message : `error: ${e.stack ?? e}`;
    if (e instanceof Fail) Object.assign(res, { expected: e.expected, seen: e.seen });
  }
  try {
    await s.close();
  } catch (e) {
    res.status = "FAIL";
    res.detail = `${res.detail ? `${res.detail}; then ` : ""}${e.message}`;
  }
  res.ms = Date.now() - t0;
  if (stopping) return;
  results.push(res);
  say(`${res.status.padEnd(4)}  ${res.host.padEnd(width)}  ${name.padEnd(18)}  ${(res.ms / 1000).toFixed(1).padStart(6)}s  ${res.detail ?? ""}`.trimEnd());
  info?.();
}

// The first DELETE revokes the key, and the second removes it.
async function removeKey(id) {
  const r = await api(`/api/keys/${id}`, { method: "DELETE" });
  expect([204, 404].includes(r.status), `DELETE of the key ${id} to answer 204`, `${r.status} ${r.text}`);
  await api(`/api/keys/${id}`, { method: "DELETE" });
}

async function removeAll() {
  await Promise.allSettled([...creating]);
  const list = await api("/api/sandboxes");
  // The session name also finds a sandbox whose create reply was lost.
  for (const sb of list.data ?? []) if (sb.pi_session === RUN && sb.state !== "destroyed") made.add(sb.id);
  const live = new Set((list.data ?? []).filter((sb) => sb.state !== "destroyed").map((sb) => sb.id));
  const left = [...made].filter((id) => live.has(id));
  await Promise.allSettled(left.map(destroy));
  for (const name of templates) await api(`/api/snapshots/${name}`, { method: "DELETE" }).catch(() => {});
  for (const id of keys) await removeKey(id).catch(() => {});
  return left;
}
for (const signal of ["SIGINT", "SIGTERM"])
  process.once(signal, () => {
    console.error(`${signal}: deleting what this run created`);
    stopping = removeAll().catch((e) => console.error(e.message)).finally(() => process.exit(130));
  });

const tierOf = (host) => (host.tiers?.includes("vm") ? "vm" : host.tiers?.[0]);
const isConnected = (h) => h.connected ?? Date.now() - Date.parse(h.last_seen) < 60000;

let health, allHosts;
try {
  health = await api("/healthz", { token: "" });
  const r = await api("/api/hosts");
  if (r.status !== 200 || !Array.isArray(r.data)) usage(`GET /api/hosts answered ${r.status} ${clip(r.text)}; an admin token or an admin-scope API key is needed`);
  allHosts = r.data;
} catch (e) {
  usage(e.message);
}
const missing = opt.hosts.filter((id) => !allHosts.some((h) => h.id === id));
if (missing.length) usage(`no such host: ${missing.join(", ")}; hosts: ${allHosts.map((h) => h.id).join(", ") || "none"}`);
const selected = opt.hosts.length ? allHosts.filter((h) => opt.hosts.includes(h.id)) : allHosts.filter(isConnected);
const hosts = selected.filter(isConnected);
if (!hosts.length) usage("no connected host");
const width = Math.max(1, ...selected.map((h) => h.id.length));
const started = Date.now();

await check("fleet", null, async () => {
  expect(health.status === 200 && health.data?.version, "/healthz with a version", `${health.status} ${health.text}`);
  const down = selected.filter((h) => !isConnected(h));
  expect(!down.length, "every selected host connected", `not connected: ${down.map((h) => h.id).join(", ")}`);
  const ignored = allHosts.filter((h) => !opt.hosts.length && !isConnected(h));
  return `version ${health.data.version}, ${hosts.length} host(s)${ignored.length ? `, not connected and not tested: ${ignored.map((h) => h.id).join(", ")}` : ""}`;
}, {
  info: () => {
    for (const h of selected)
      say(`      ${h.id}: ${h.backend}, ${h.connection ?? "direct"}${isConnected(h) ? "" : " (not connected)"}, tiers ${(h.tiers ?? []).join("+")}, capacity ${h.caps?.cpus ?? "?"} cpus / ${h.caps?.mem_mib ?? "?"} MiB, committed ${h.committed?.cpus ?? "?"} cpus / ${h.committed?.mem_mib ?? "?"} MiB`);
  },
});

let templateQueue = Promise.resolve();
const oneAtATime = (fn) => {
  const next = templateQueue.then(fn);
  templateQueue = next.catch(() => {});
  return next;
};

async function testHost(host) {
  const tier = tierOf(host);
  const names = egressNames(host);
  const on = (name, fn) => check(name, host, fn, { tier });
  const dirAt = opt.workspace ? { workspace: { host_path: opt.workspace } } : {};

  await on("create-exec", async (s) => {
    const sb = await s.create();
    expect(sb.host_id === host.id, `host_id ${host.id}`, sb.host_id);
    expect(sb.backend === host.backend, `backend ${host.backend}`, sb.backend);
    expect(sb.isolation === tier, `tier ${tier}`, sb.isolation);
    const path = new URL(sb.endpoint).pathname;
    const tail = `${host.connection === "tunnel" ? `/hosts/${host.id}` : ""}/sandboxes/${sb.id}/agent`;
    expect(path.endsWith(tail), `an endpoint ending in ${tail}`, sb.endpoint);
    const word = randomBytes(6).toString("hex");
    expect((await run(sb, `echo ${word}`)) === word, `echo to print ${word}`, "other output");
    for (const [what, token] of [["no token", ""], ["a wrong token", `${sb.token.slice(0, -4)}AAAA`]]) {
      const r = await req(`${sb.endpoint}/exec`, { method: "POST", token, json: { cmd: "echo must-not-run" } });
      expect(r.status === 401, `401 with ${what}`, `${r.status} ${r.text}`);
    }
    return `${sb.id} tier ${sb.isolation}, ${sb.size ?? "?"}, ${sb.workspace_mode ?? "?"}`;
  });

  await on("workspace", async (s) => {
    const sb = await s.create(dirAt);
    if (sb.workspace_mode !== "upload" && !opt.workspace) skip(`the workspace is mounted (${sb.workspace_mode}); pass --workspace <dir> that exists on the host`);
    const dir = `${sb.workspace_path}/${RUN}`;
    const fs = async (route, path, o = {}, want = 200) => {
      const r = await req(`${sb.endpoint}/fs/${route}${path === null ? "" : `?path=${encodeURIComponent(path)}`}`, { token: sb.token, timeout: 60000, ...o });
      expect(r.status === want, `fs/${route} to answer ${want}`, `${r.status} ${r.text}`);
      return r;
    };
    try {
      await fs("mkdir", null, { method: "POST", json: { path: `${dir}/sub` } }, 204);
      const text = `hello ${RUN}\n`;
      await fs("write", `${dir}/sub/hello.txt`, { method: "PUT", body: text }, 204);
      const read = await fs("read", `${dir}/sub/hello.txt`);
      expect(read.text === text, "the file to read back as written", read.text);
      const list = await fs("list", `${dir}/sub`);
      expect(list.data?.includes("hello.txt"), "hello.txt in the listing", list.text);
      const big = randomBytes(1 << 20);
      await fs("write", `${dir}/big.bin`, { method: "PUT", body: big }, 204);
      const back = await fs("read", `${dir}/big.bin`);
      expect(back.buf.equals(big), "1 MiB to come back byte for byte", `${back.buf.length} bytes that differ`);
      const sum = createHash("sha256").update(big).digest("hex");
      const inside = await run(sb, `sha256sum ${quote(`${dir}/big.bin`)} 2>/dev/null || shasum -a 256 ${quote(`${dir}/big.bin`)}`);
      expect(inside.startsWith(sum), "exec to see the same file", inside);
    } finally {
      await exec(sb, `rm -rf ${quote(dir)}`).catch(() => {});
    }
    return `${sb.workspace_mode} under ${sb.workspace_path}, 1 MiB round trip`;
  });

  await on("egress", async (s) => {
    const sb = await s.create();
    await need(sb, "curl");
    const reached = await checkProxy(sb, names);
    for (const url of ["https://1.1.1.1/", "http://169.254.169.254/latest/meta-data/"]) {
      const r = await exec(sb, `curl --noproxy '*' -s -m 5 -o /dev/null -w '%{http_code}' ${url}`);
      expect(r.exit !== 0, `a direct connection to ${url} to fail`, out(r));
    }
    const meta = await status(sb, "http://169.254.169.254/latest/meta-data/", "%{http_code}");
    expect(meta === "403", "the proxy to refuse the metadata address with 403", `HTTP=${meta}`);
    const found = (list, type, name) => list.some((e) => e.type === type && e.data?.host === name);
    const all = (list) => (!reached || found(list, "egress.allow", reached)) && (!names.denied || found(list, "egress.deny", names.denied));
    const list = await eventsOf(sb.id, all);
    const seen = list.filter((e) => e.type.startsWith("egress.")).map((e) => `${e.type} ${e.data?.host}`);
    expect(all(list), `egress.allow for ${reached} and egress.deny for ${names.denied} in the events`, seen.join(", ") || "no egress events");
    return `${reached ? `allowed ${reached}` : "no plain name in the policy"}, ${names.denied ? "unlisted 403" : "the policy allows every name"}, direct and metadata refused, events recorded`;
  });

  await on("events", async (s) => {
    const sb = await s.create();
    const other = await s.create();
    const { ws, got, open } = stream(sb);
    try {
      expect(await open(15000), "the event stream to open", ws.url);
      await run(other, "echo other");
      const call = `acc-${randomBytes(4).toString("hex")}`;
      await run(sb, "echo mine", { headers: { "X-Pi-Session": RUN, "X-Tool-Call-Id": call } });
      const mine = (type) => got.some((e) => e.type === type && e.tool_call_id === call);
      for (let i = 0; i < 50 && !(mine("exec.start") && mine("exec.end")); i++) await sleep(200);
      expect(mine("exec.start") && mine("exec.end"), `exec.start and exec.end for tool call ${call} on the stream`, got.map((e) => e.type).join(",") || "no events");
      await sleep(1000);
      const foreign = got.filter((e) => e.sandbox_id !== sb.id);
      expect(!foreign.length, `only events of ${sb.id}`, foreign.map((e) => `${e.type} of ${e.sandbox_id}`).join(","));
    } finally {
      ws.close();
    }
    return `${got.length} events, all of this sandbox`;
  });

  await on("event-stream-close", async (s) => {
    const sb = await s.create();
    const { want, done } = collect();
    const first = stream(sb);
    expect(await first.open(15000), "the event stream to open", first.ws.url);
    const t0 = Date.now();
    first.ws.close(1000);
    const end = await within(first.closed, 5000);
    want(end?.wasClean, "the server's close within 5 s", end ? `the connection dropped without a close frame, code ${end.code}` : "no close after 5 s");
    const took = Date.now() - t0;
    for (let i = 1; i <= 20; i++) {
      const next = stream(sb);
      expect(await next.open(5000), `stream ${i} of 20 to open within 5 s`, "not open");
      next.ws.close(1000);
    }
    const last = stream(sb);
    expect(await last.open(5000), "the 21st stream to open within 5 s", "not open");
    const call = `acc-${randomBytes(4).toString("hex")}`;
    const until = Date.now() + 5000;
    await run(sb, "true", { headers: { "X-Tool-Call-Id": call } });
    const arrived = () => last.got.some((e) => e.tool_call_id === call);
    while (!arrived() && Date.now() < until) await sleep(100);
    last.ws.close(1000);
    want(arrived(), "an event on the 21st stream within 5 s", `${last.got.length} events, none of this exec`);
    done();
    return `closed by the server in ${took} ms, the 21st stream delivered`;
  });

  await on("limits", async () => {
    const notes = [], failed = [];
    const step = async (label, fn) => {
      const s = scope(host, tier);
      try {
        notes.push(await fn(s));
      } catch (e) {
        if (e instanceof Skip) notes.push(`${label}: skipped, ${e.message}`);
        else failed.push({ label, e });
      }
      await s.close().catch((e) => failed.push({ label: `${label} cleanup`, e }));
    };

    await step("memory", async (s) => {
      if (tier === "native") skip("not checked on the native tier");
      const sb = await s.create();
      await need(sb, "python3");
      const mem = sb.limits?.mem_mib ?? 512;
      const keep = quote(`${sb.workspace_path}/${RUN}.keep`);
      // A restart removes /tmp, so this file shows which outcome occurred.
      await run(sb, `echo ${RUN} > ${keep} && touch /tmp/${RUN}`);
      const cmd = `python3 -c "
a=[]
for i in range(${Math.ceil(mem / 32) + 4}): a.append(b'x'*(32<<20))
print('SURVIVED')"`;
      const r = await req(`${sb.endpoint}/exec`, { method: "POST", token: sb.token, json: { cmd, timeout_ms: 60000 }, timeout: 120000 });
      const { want, done } = collect();
      const state = async () => (await api(`/api/sandboxes/${sb.id}`)).data?.state;
      if (r.status === 200 && r.data) {
        want(r.data.exit !== 0 && !r.data.stdout.includes("SURVIVED"), `an allocation over ${mem} MiB to be killed`, out(r.data));
        const after = await exec(sb, `test -e /tmp/${RUN} && cat ${keep}`);
        want(after.exit === 0 && after.stdout.trim() === RUN, "the same sandbox to answer after the kill, /tmp included", `${out(after)}; state ${await state()}`);
        done();
        return `memory: over ${mem} MiB, outcome (a) only the process was killed`;
      }
      want(/out of memory/i.test(r.text), "an exec error that says the sandbox ran out of memory", `${r.status} ${r.text}`);
      let now = await state();
      for (const until = Date.now() + 30000; !["stopped", "destroyed"].includes(now) && Date.now() < until; now = await state()) await sleep(1000);
      const restartable = sb.info?.auto_stop_secs > 0;
      want(now === "stopped" || (now === "destroyed" && !restartable), `state ${restartable ? "stopped" : "stopped or destroyed"}`, now);
      const oom = (e) => e.type === "security.alert" && e.data?.rule === "resource.limit" && /memory|oom/i.test(e.data?.msg ?? "");
      const list = await eventsOf(sb.id, (l) => l.some(oom));
      want(list.some(oom), "a memory resource.limit alert in the events", list.filter((e) => e.type !== "sandbox.usage").map((e) => `${e.type}${e.data?.reason ? `:${e.data.reason}` : ""}`).join(","));
      if (now === "stopped") {
        const woke = await exec(sb, `cat ${keep}`, { timeout_ms: 60000 });
        want(woke.exit === 0 && woke.stdout.trim() === RUN, "the next exec to wake it with the file intact", out(woke));
      }
      done(["outcome (b): the pod was killed as a group"]);
      return `memory: over ${mem} MiB, outcome (b) the pod was killed as a group, ${now === "stopped" ? "stopped and woke with its file" : "destroyed"}`;
    });

    await step("forks", async (s) => {
      if (tier === "native") skip("not checked on the native tier");
      const sb = await s.create();
      await need(sb, "python3");
      const pids = sb.limits?.pids ?? 512;
      const tries = Math.max(1000, pids * 4);
      // Keep the limit, else a host without a memory limit can fail.
      const bomb = await exec(sb, `python3 -c "
import os,signal,time
p=[]
try:
  for i in range(${tries}):
    c=os.fork()
    if c==0: time.sleep(20); os._exit(0)
    p.append(c)
except OSError: print('limited',len(p))
else: print('spawned',len(p))
for c in p: os.kill(c,signal.SIGKILL)
for c in p: os.waitpid(c,0)
"`, { timeout_ms: 60000 });
      const stopped = bomb.stdout.match(/limited (\d+)/)?.[1];
      expect((await run(sb, "echo alive")) === "alive", "the sandbox to answer after the fork test", "no answer");
      if (stopped || (bomb.exit !== 0 && !bomb.stdout.includes("spawned"))) return `forks stopped at ${stopped ?? "a kill"} (size pids ${pids})`;
      if (host.backend === "kubernetes") return `${tries} forks NOT stopped: pids is not enforced per pod on Kubernetes, set the kubelet's podPidsLimit`;
      throw new Fail(`a fork bomb to be stopped (size pids ${pids})`, out(bomb));
    });

    await step("system directories", async (s) => {
      const sb = await s.create();
      const r = await exec(sb, `for d in /usr /usr/local/bin /etc /opt; do touch $d/${RUN} 2>/dev/null && { echo WROTE $d; rm -f $d/${RUN}; }; done; true`);
      expect(!r.stdout.includes("WROTE"), "writes to system directories to fail", r.stdout);
      return "system directories read-only";
    });

    if (failed.length) {
      const e = new Fail(failed.map((f) => `${f.label}: ${f.e.expected ?? "no error"}`).join(" | "), failed.map((f) => f.e.seen ?? f.e.message).join(" | "));
      e.message = [...failed.map((f) => `${f.label}: ${f.e.message}`), ...notes].join("; ");
      throw e;
    }
    return notes.join("; ");
  });

  await on("concurrency", async (s) => {
    // Use small limits, so five fit on a two-CPU host.
    const limits = { cpus: 0.25, mem_mib: 256, disk_mib: 256 };
    const made5 = await Promise.allSettled(Array.from({ length: 5 }, () => s.create({ limits })));
    const bad = made5.filter((r) => r.status === "rejected");
    if (bad.length && bad.every((r) => /no host has .* free/.test(r.reason.seen))) skip(`not enough free capacity: ${bad[0].reason.seen}`);
    if (bad.length) throw new Fail("5 creates at once to succeed", `${bad.length} failed: ${bad[0].reason.seen ?? bad[0].reason.message}`);
    const sbs = made5.map((r) => r.value);
    const seen = await Promise.all(sbs.map((sb) => run(sb, `echo "$SBX_ID"`)));
    expect(new Set(seen).size === 5 && seen.every((id, i) => id === sbs[i].id), "each exec to run in its own sandbox", seen.join(","));
    return "5 created at once, each exec in its own sandbox";
  });

  await on("preview", async (s) => {
    const sb = await s.create();
    await need(sb, "python3");
    await need(sb, "curl");
    const mark = `preview-${randomBytes(8).toString("hex")}`;
    const port = 20000 + (randomBytes(2).readUInt16BE() % 10000);
    await run(sb, `d=$(mktemp -d) && echo ${mark} > $d/index.html && cd $d && { nohup python3 -m http.server ${port} --bind 127.0.0.1 >/dev/null 2>&1 & } && for i in $(seq 50); do curl --noproxy '*' -sf http://127.0.0.1:${port}/ >/dev/null && exit 0; sleep 0.2; done; exit 1`);
    const made = await api(`/api/sandboxes/${sb.id}/preview`, { method: "POST", json: { port } });
    expect(made.status === 200 && made.data?.url && made.data.token, "a preview with url and token", `${made.status} ${made.text}`);
    const { url, token } = made.data;
    const got = await req(url, { token: "", headers: { "X-Sbx-Preview": token } });
    expect(got.status === 200 && got.text.includes(mark), `200 with the body from ${url}`, `${got.status} ${got.text}`);
    const anon = await req(url, { token: "" });
    expect(anon.status === 401, "401 without a preview token", `${anon.status} ${anon.text}`);
    const origin = new URL(url).origin;
    expect(origin !== new URL(cp).origin, "the preview on an origin of its own", url);
    const old = await api(`/preview/${sb.id}/${port}/`, { token: "", redirect: "manual" });
    const to = old.headers.get("location") ?? "";
    expect(old.status === 307 && to.startsWith(`${origin}/preview/${sb.id}/${port}/`), `307 to ${origin} from /preview on the main URL`, `${old.status} ${to}`);
    return `served on ${origin}`;
  });

  await on("stop-start", async (s) => {
    const value = randomBytes(8).toString("hex");
    const sb = await s.create({ env: { ACCEPTANCE_VALUE: value }, ...dirAt });
    const keeps = sb.workspace_mode === "upload" || tier === "remote" || Boolean(opt.workspace);
    const file = quote(`${sb.workspace_path}/${RUN}.keep`);
    try {
      if (keeps) await run(sb, `printf %s ${value} > ${file} && chmod 600 ${file}`);
      const life = (verb) => api(`/api/sandboxes/${sb.id}/${verb}`, { method: "POST", timeout: 120000 });
      const state = async () => (await api(`/api/sandboxes/${sb.id}`)).data?.state;
      const stop = await life("stop");
      if (stop.status === 409 && /storage class|tier/.test(stop.text)) skip(stop.data?.error ?? stop.text);
      expect(stop.status === 204 || stop.status === 200, "stop to succeed", `${stop.status} ${stop.text}`);
      const stopped = await state();
      expect(stopped === "stopped", "state stopped", stopped);
      const woke = await run(sb, keeps ? `echo "$ACCEPTANCE_VALUE"; cat ${file}; echo; stat -c %a ${file} 2>/dev/null || stat -f %Lp ${file}` : `echo "$ACCEPTANCE_VALUE"`, { timeout_ms: 60000 });
      const want = keeps ? `${value}\n${value}\n600` : value;
      expect(woke === want, keeps ? "env var, file and mode 600 intact after the wake" : "the env var intact after the wake", woke);
      const awake = await state();
      expect(awake === "ready" || awake === "busy", "state ready after the wake", awake);
      if (await has(sb, "curl")) await checkProxy(sb, names);
      if (tier !== "remote") {
        const pause = await life("pause");
        expect(pause.status === 409, "pause to answer 409", `${pause.status} ${pause.text}`);
      }
    } finally {
      if (opt.workspace) await exec(sb, `rm -f ${file}`).catch(() => {});
    }
    return `${keeps ? "file, mode and env" : "env (file not checked: needs --workspace)"} kept, egress works after the wake`;
  });

  await on("template", (s) => oneAtATime(async () => {
    if (!opt.templates) skip("needs --templates");
    if (tier !== "vm" && tier !== "remote") skip(`no templates on the ${tier} tier`);
    const name = `acceptance-${randomBytes(4).toString("hex")}`;
    templates.add(name);
    try {
      const r = await api("/api/snapshots", { method: "POST", json: { name, source: { image: "python:3.12-slim" }, runtime: tier }, timeout: 60000 });
      expect(r.status === 202, "202 from POST /api/snapshots", `${r.status} ${r.text}`);
      let row;
      for (const until = Date.now() + 300000; Date.now() < until && !stopping; await sleep(3000)) {
        row = (await api("/api/snapshots")).data?.find?.((x) => x.name === name && x.host_id === host.id);
        if (row && row.state !== "building") break;
      }
      expect(row?.state === "active", "the template active within 5 minutes", row ? `${row.state} ${row.error ?? ""}` : "no row for this host");
      const sb = await s.create({ template: name });
      const version = await run(sb, "python3 --version");
      expect(version.startsWith("Python 3.12"), "Python 3.12", version);
      await destroy(sb.id);
      return `${version} from the template, scan grade ${row.security?.grade ?? "-"}`;
    } finally {
      await s.close().catch(() => {});
      const del = await api(`/api/snapshots/${name}`, { method: "DELETE", timeout: 60000 });
      expect([200, 204, 404].includes(del.status), `the template ${name} to be deleted`, `${del.status} ${del.text}`);
    }
  }));
}
await Promise.all(hosts.map(testHost));

if (selected.length >= 2)
  await check("isolation", null, async (s) => {
    if (hosts.length < 2) skip("fewer than 2 connected hosts");
    const [a, b] = hosts;
    const pair = [];
    for (const h of [a, b]) pair.push(await s.create({ isolation: tierOf(h) }, h));
    for (const sb of pair) await run(sb, "true");
    for (const [mine, theirs] of [pair, [...pair].reverse()]) {
      const r = await req(`${theirs.endpoint}/exec`, { method: "POST", token: mine.token, json: { cmd: "echo must-not-run" } });
      expect(r.status === 401 || r.status === 403, `the token of ${mine.id} refused on ${theirs.id}`, `${r.status} ${r.text}`);
    }
    for (const [i, sb] of pair.entries()) {
      const list = await eventsOf(sb.id, (l) => l.some((e) => e.type === "exec.end"));
      expect(list.some((e) => e.type === "exec.end"), `exec.end in the events of ${sb.id}`, list.map((e) => e.type).join(",") || "no events");
      const wrong = list.filter((e) => e.host_id !== [a, b][i].id || e.sandbox_id !== sb.id);
      expect(!wrong.length, `events of ${sb.id} to carry host_id ${[a, b][i].id}`, wrong.map((e) => `${e.type} ${e.host_id} ${e.sandbox_id}`).join(","));
    }
    return `${a.id} and ${b.id}: tokens do not cross, events carry their own host_id`;
  });

await check("named-host-errors", null, async () => {
  const create = async (json) => {
    const r = await api("/api/sandboxes", { method: "POST", json: { pi_session: RUN, ...json }, timeout: 180000 });
    if (r.data?.id) made.add(r.data.id);
    return r;
  };
  const { want, done } = collect();
  const ghost = await create({ host_id: `${RUN}-nohost`, size: "micro" });
  want(ghost.status === 404 && /unknown host/.test(ghost.text), "404 unknown host for a host that does not exist", `${ghost.status} ${ghost.text}`);
  const host = hosts.find((h) => h.caps?.cpus && h.caps?.mem_mib);
  if (host) {
    const limits = { cpus: host.caps.cpus * 4 + 1, mem_mib: host.caps.mem_mib * 4, disk_mib: 512 };
    const big = await create({ host_id: host.id, isolation: tierOf(host), limits });
    want(big.status === 503 && mentions(big.data?.error ?? "", host.id), `503 naming ${host.id} for ${limits.cpus} cpus / ${limits.mem_mib} MiB`, `${big.status} ${big.text}`);
  }
  done();
  return host ? `unknown host 404, too large 503 naming ${host.id}` : "unknown host 404; no host reports its capacity";
});

await check("api-key", null, async () => {
  const self = await api("/api/keys/self");
  if (self.data?.id !== "admin") skip("the token given is not the admin token");
  const [host] = hosts;
  const created = await api("/api/keys", { method: "POST", json: { name: RUN, scopes: ["sandboxes"], limits: { max_concurrent: 1 } } });
  expect(created.status === 201 && created.data?.key && created.data.id, "201 from POST /api/keys", `${created.status} ${created.text}`);
  const { id, key } = created.data;
  keys.add(id);
  const s = scope(host, tierOf(host));
  const own = [];
  const create = async (json) => {
    const r = await api("/api/sandboxes", { method: "POST", token: key, json: { pi_session: RUN, isolation: tierOf(host), ...json }, timeout: 180000 });
    if (r.data?.id) { made.add(r.data.id); own.push(r.data.id); }
    return r;
  };
  const { want, done } = collect();
  try {
    const other = await s.create();
    const peek = await api(`/api/sandboxes/${other.id}`, { token: key });
    want(peek.status === 403 || peek.status === 404, "403 or 404 for the key on the admin's sandbox", `${peek.status} ${peek.text}`);
    // Do this while the key has no sandbox, so the quota cannot affect the answer.
    const caps = allHosts.map((h) => h.caps ?? {});
    const big = await create({ limits: { cpus: Math.max(64, ...caps.map((c) => c.cpus ?? 0)) * 4, mem_mib: Math.max(65536, ...caps.map((c) => c.mem_mib ?? 0)) * 4, disk_mib: 512 } });
    const named = allHosts.filter((h) => mentions(big.text, h.id)).map((h) => h.id);
    want(big.status >= 400 && !named.length, "a refusal of a too-large size that names no host", `${big.status} ${big.text}`);
    const tries = await Promise.all(Array.from({ length: 5 }, () => create({ host_id: host.id, size: "micro" })));
    const codes = tries.map((r) => r.status).sort();
    want(codes.join() === "201,429,429,429,429", "exactly 1 of 5 creates at once to succeed, the others 429", `${codes.join()} ${tries.find((r) => r.status !== 201 && r.status !== 429)?.text ?? ""}`);
  } finally {
    await Promise.allSettled(own.map(destroy));
    await s.close();
    await removeKey(id);
  }
  done();
  return "max_concurrent 1 held under 5 creates at once, no access to others, no host names in the refusal";
});

await check("cleanup", null, async () => {
  const left = await removeAll();
  let live, rows;
  for (const until = Date.now() + 30000; ; await sleep(1000)) {
    const r = await api("/api/sandboxes");
    expect(r.status === 200 && Array.isArray(r.data), "GET /api/sandboxes to answer 200", `${r.status} ${r.text}`);
    live = r.data.filter((sb) => (made.has(sb.id) || sb.pi_session === RUN) && sb.state !== "destroyed");
    rows = templates.size ? ((await api("/api/snapshots")).data ?? []).filter((x) => templates.has(x.name)) : [];
    if ((!live.length && !rows.length) || Date.now() > until) break;
  }
  expect(!live.length, "every sandbox of this run destroyed", live.map((sb) => `${sb.id} ${sb.state}`).join(","));
  expect(!rows.length, "every template of this run deleted", rows.map((x) => `${x.name} on ${x.host_id}`).join(","));
  if (keys.size) {
    const usable = ((await api("/api/keys")).data ?? []).filter((k) => keys.has(k.id) && !k.revoked_at);
    expect(!usable.length, "the API key of this run revoked", usable.map((k) => k.id).join(","));
  }
  return `${made.size} sandboxes gone${left.length ? ` (${left.length} were still live and were deleted now)` : ""}`;
});

if (stopping) await stopping;
const count = (s) => results.filter((r) => r.status === s).length;
const summary = { url: cp, run: RUN, ok: count("FAIL") === 0, passed: count("ok"), failed: count("FAIL"), skipped: count("skip"), ms: Date.now() - started };
say(`${summary.ok ? "PASS" : "FAIL"}: ${summary.passed} ok, ${summary.failed} failed, ${summary.skipped} skipped in ${(summary.ms / 1000).toFixed(0)}s`);
if (opt.json) console.log(JSON.stringify({ ...summary, results }));
// An unanswered WebSocket close keeps the process alive, so exit after stdout flushes.
process.stdout.write("", () => process.exit(summary.ok ? 0 : 1));
