import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { createHash } from "node:crypto";
import { execFile, execFileSync } from "node:child_process";
import { mkdir, mkdtemp, readdir, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const sbx = fileURLToPath(new URL("../bin/sbx", import.meta.url));
const run = (cwd, url, ...args) =>
	new Promise((resolve) => {
		execFile(process.execPath, [sbx, ...args, ...(url ? ["--url", url] : [])], { cwd, env: { ...process.env, SBX_ADMIN_TOKEN: "a" } }, (e, stdout, stderr) =>
			resolve({ code: e?.code ?? 0, stdout, stderr }),
		);
	});

function frame(obj) {
	const body = Buffer.from(JSON.stringify(obj));
	const wide = body.length > 65535;
	const head = Buffer.alloc(body.length < 126 ? 2 : wide ? 10 : 4);
	head[0] = 0x81;
	head[1] = body.length < 126 ? body.length : wide ? 127 : 126;
	if (wide) head.writeBigUInt64BE(BigInt(body.length), 2);
	else if (body.length >= 126) head.writeUInt16BE(body.length, 2);
	return Buffer.concat([head, body]);
}

async function fake(state) {
	const server = http.createServer((req, res) => {
		req.resume();
		req.on("end", () => {
			const path = req.url.split("?")[0];
			const send = (status, body) => {
				res.writeHead(status, { "content-type": "application/json" });
				res.end(body === undefined ? undefined : JSON.stringify(body));
			};
			const url = `http://127.0.0.1:${server.address().port}`;
			state.seen.push(`${req.method} ${path}`);
			if (path === "/healthz") return send(200, { ok: true });
			if (path === "/api/sandboxes") return send(201, { id: "sbx_1", endpoint: `${url}/sandboxes/sbx_1/agent`, token: "t", backend: state.backend, workspace_mode: state.mode, workspace_path: state.ws });
			if (path === "/api/sandboxes/sbx_1") return send(200, { id: "sbx_1", backend: state.backend, workspace_path: state.ws });
			if (path === "/sandboxes/sbx_1/agent/fs/tar" && req.method === "GET") {
				if (state.broken) return send(500, { error: "boom" });
				res.writeHead(200);
				return res.end(state.tar);
			}
			send(204);
		});
	});
	server.on("upgrade", (req, socket) => {
		const accept = createHash("sha1").update(`${req.headers["sec-websocket-key"]}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest("base64");
		socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
		socket.on("error", () => {});
		socket.once("data", () => {
			if (req.url.startsWith("/api/")) socket.write(frame({ type: "stdout", data: state.tar.toString("base64") }));
			socket.write(frame({ type: "exit", code: req.url.startsWith("/api/") ? 0 : state.exit }));
			// A real server answers with a close frame and FIN.
			socket.end(Buffer.from([0x88, 0x02, 0x03, 0xe8]));
		});
	});
	await new Promise((r) => server.listen(0, "127.0.0.1", r));
	return { server, url: `http://127.0.0.1:${server.address().port}` };
}

async function setup(extra) {
	const sandbox = await mkdtemp(join(tmpdir(), "sbx-guest-"));
	await mkdir(join(sandbox, "build"));
	await writeFile(join(sandbox, "out.txt"), "result");
	await writeFile(join(sandbox, "kept.txt"), "from the sandbox");
	await writeFile(join(sandbox, "build/a.txt"), "artifact");
	await writeFile(join(sandbox, ".env"), "STOLEN");
	const local = await mkdtemp(join(tmpdir(), "sbx-local-"));
	await writeFile(join(local, "kept.txt"), "old");
	await writeFile(join(local, "local-only.txt"), "mine");
	await writeFile(join(local, ".env"), "SECRET");
	const tar = execFileSync("tar", ["-cf", "-", "-C", sandbox, "."], { env: { ...process.env, COPYFILE_DISABLE: "1" } });
	const state = { seen: [], tar, ws: local, backend: "kubernetes", mode: "upload", exit: 0, ...extra };
	return { state, local, ...(await fake(state)) };
}

const pulled = async (dir) => {
	assert.equal(await readFile(join(dir, "out.txt"), "utf8"), "result");
	assert.equal(await readFile(join(dir, "kept.txt"), "utf8"), "from the sandbox");
	assert.equal(await readFile(join(dir, "local-only.txt"), "utf8"), "mine");
	assert.equal(await readFile(join(dir, ".env"), "utf8"), "SECRET");
	assert.equal((await readdir(dir)).includes("build"), false);
};

test("sbx pull brings back what the upload would carry, over the local files", async () => {
	const { state, local, server, url } = await setup();
	try {
		const r = await run(local, url, "pull", "sbx_1", "--skip-ignored");
		assert.equal(r.code, 0, r.stderr);
		assert.match(r.stdout, /pulled 2 file\(s\) into .*; 2 ignored file\(s\) left in the sandbox/);
		await pulled(local);
		const other = join(local, "..", `${local.split("/").at(-1)}-to`);
		assert.equal((await run(local, url, "pull", "sbx_1", "--to", other)).code, 0);
		assert.deepEqual((await readdir(other)).sort(), [".env", "build", "kept.txt", "out.txt"]);
		const small = await run(local, url, "pull", "sbx_1", "--max-size", "1", "--to", `${other}-small`);
		assert.equal(small.code, 1);
		assert.match(small.stderr, /larger than --max-size/);
		await assert.rejects(() => readdir(`${other}-small`));
		state.backend = "podman";
		assert.match((await run(local, url, "pull", "sbx_1")).stdout, /is mounted in the sandbox: nothing to pull/);
	} finally {
		server.closeAllConnections();
		server.close();
	}
});

test("sbx run --pull pulls before destroying and keeps the command's exit code; without it, nothing comes back", async () => {
	const { state, local, server, url } = await setup({ exit: 3 });
	try {
		const plain = await run(local, "", "run", "--url", url, "--", "false");
		assert.equal(plain.code, 3);
		assert.match(plain.stderr, /changes are not copied back \(use --pull\)/);
		assert.equal(state.seen.includes("GET /sandboxes/sbx_1/agent/fs/tar"), false);

		state.seen.length = 0;
		const r = await run(local, "", "run", "--pull", "--skip-ignored", "--url", url, "--", "false");
		assert.equal(r.code, 3, r.stderr);
		await pulled(local);
		assert.ok(state.seen.indexOf("GET /sandboxes/sbx_1/agent/fs/tar") < state.seen.indexOf("DELETE /sandboxes/sbx_1"));

		state.seen.length = 0;
		state.broken = true;
		state.exit = 0;
		const failed = await run(local, "", "run", "--pull", "--url", url, "--", "true");
		assert.equal(failed.code, 1);
		assert.match(failed.stderr, /sandbox sbx_1 kept; retry with: sbx pull sbx_1/);
		assert.equal(state.seen.includes("DELETE /sandboxes/sbx_1"), false);
	} finally {
		server.closeAllConnections();
		server.close();
	}
});
