// workspace_mode decides the upload, and host_id is sent.
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { acquire } from "../dist/index.js";

test("upload follows workspace_mode, falling back to isolation when absent; hostId is sent as host_id", async () => {
	const dir = await mkdtemp(join(tmpdir(), "sbx-v55-"));
	await writeFile(join(dir, "f.txt"), "x");
	let reply;
	let body;
	let uploads = 0;
	const server = http.createServer((req, res) => {
		const chunks = [];
		req.on("data", (c) => chunks.push(c));
		req.on("end", () => {
			const send = (status, obj) => {
				res.writeHead(status, { "content-type": "application/json" });
				res.end(obj === undefined ? undefined : JSON.stringify(obj));
			};
			if (req.url === "/healthz") return send(200, { ok: true });
			if (req.url === "/api/sandboxes") {
				body = JSON.parse(Buffer.concat(chunks).toString());
				const endpoint = `http://127.0.0.1:${server.address().port}/hosts/east/sandboxes/sbx_1/agent`;
				return send(201, { id: "sbx_1", endpoint, token: "t", backend: "kubernetes", workspace_path: dir, tls_fingerprint: "", ...reply });
			}
			if (req.url.startsWith("/hosts/east/sandboxes/sbx_1/agent/fs/tar")) uploads++;
			send(204);
		});
	});
	await new Promise((r) => server.listen(0, "127.0.0.1", r));
	const url = `http://127.0.0.1:${server.address().port}`;
	try {
		for (const [r, mode, want] of [
			[{ isolation: "vm", workspace_mode: "upload" }, "upload", 1],
			[{ isolation: "remote", workspace_mode: "mount" }, "mount", 0],
			[{ isolation: "remote" }, "upload", 1],
			[{ isolation: "vm" }, "mount", 0],
			[{ isolation: "remote", workspace_mode: "" }, "upload", 1],
			[{ isolation: "vm", workspace_mode: "" }, "mount", 0],
		]) {
			reply = r;
			uploads = 0;
			const res = await acquire(url, dir, "s", { hostId: "east" });
			assert.equal(res.workspaceMode, mode, JSON.stringify(r));
			assert.equal(res.client.workspaceMode, mode, JSON.stringify(r));
			assert.equal(uploads, want, JSON.stringify(r));
			assert.equal(body.host_id, "east");
		}
		await acquire(url, dir, "s");
		assert.equal("host_id" in body, false);
	} finally {
		server.closeAllConnections();
		server.close();
	}
});

test("hostId against a worker is refused before anything is created; sbx refuses --host when joining", async () => {
	const seen = [];
	const server = http.createServer((req, res) => {
		seen.push(`${req.method} ${req.url}`);
		res.writeHead(200, { "content-type": "application/json" });
		res.end(JSON.stringify({ ok: true, backend: "podman" }));
	});
	await new Promise((r) => server.listen(0, "127.0.0.1", r));
	const url = `http://127.0.0.1:${server.address().port}`;
	const sbx = fileURLToPath(new URL("../bin/sbx", import.meta.url));
	const run = (...args) => promisify(execFile)(process.execPath, [sbx, ...args]).then(() => "", (e) => e.stderr);
	try {
		await assert.rejects(acquire(url, undefined, "s", { hostId: "east" }), /needs the control plane URL/);
		assert.match(await run("run", "--host", "east", "--url", url, "--", "true"), /--host\) needs the control plane URL/);
		assert.match(await run("shell", "sbx_1", "--host", "east", "--url", url), /--host only applies when creating/);
		assert.deepEqual(seen.filter((s) => !s.endsWith("/healthz")), []);
	} finally {
		server.closeAllConnections();
		server.close();
	}
});

test("a create that answers 504 is repeated with the same request_id", async () => {
	const ids = [];
	const server = http.createServer((req, res) => {
		const chunks = [];
		req.on("data", (c) => chunks.push(c));
		req.on("end", () => {
			const send = (status, obj) => {
				res.writeHead(status, { "content-type": "application/json" });
				res.end(JSON.stringify(obj));
			};
			if (req.url === "/healthz") return send(200, { ok: true });
			ids.push(JSON.parse(Buffer.concat(chunks).toString()).request_id);
			if (ids.length === 1) return send(504, { error: "the sandbox is still starting" });
			const endpoint = `http://127.0.0.1:${server.address().port}/sandboxes/sbx_1/agent`;
			send(201, { id: "sbx_1", endpoint, token: "t", backend: "kubernetes", workspace_path: "/w" });
		});
	});
	await new Promise((r) => server.listen(0, "127.0.0.1", r));
	try {
		const res = await acquire(`http://127.0.0.1:${server.address().port}`, undefined, "s");
		assert.equal(res.id, "sbx_1");
		assert.equal(ids.length, 2);
		assert.equal(ids[0], ids[1]);
		assert.match(ids[0], /^[A-Za-z0-9_-]{22,64}$/);
	} finally {
		server.closeAllConnections();
		server.close();
	}
});
