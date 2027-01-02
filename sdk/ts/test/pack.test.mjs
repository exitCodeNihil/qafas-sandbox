import { test } from "node:test";
import assert from "node:assert/strict";
import { lstat, mkdir, mkdtemp, readFile, readdir, readlink, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { packWorkspace, skippedNotice, unpackTar, validateTar } from "../dist/index.js";

// The one thing this must never do is upload a credential. Build a workspace with
// the usual offenders and assert on the actual archive members.
test("the workspace tar carries source and git history, never secrets or build output", async () => {
	const root = await mkdtemp(join(tmpdir(), "sbx-pack-"));
	const write = async (rel, body = "x") => {
		const p = join(root, rel);
		await mkdir(join(p, ".."), { recursive: true });
		await writeFile(p, body);
	};
	await write("src/main.ts");
	await write(".git/objects/ab/cdef");
	await write(".git/config");
	await write(".env", "OPENAI_API_KEY=sk-live");
	await write(".env.production", "x");
	await write(".env.example", "OPENAI_API_KEY=");
	await write("node_modules/left-pad/index.js");
	await write("dist/bundle.js");
	await write("deploy/server.key");
	await write("deploy/tls.pem");
	await write(".ssh/id_rsa");
	await write("credentials.json");
	await write("debug.log");
	await write("notes/keep.md");
	await write("notes/draft.md");
	await write(".sbxignore", "# local additions\nnotes/draft.md\n");

	const { tar, files } = await packWorkspace(root);
	const members = execFileSync("tar", ["-tf", "-"], { input: tar })
		.toString()
		.split("\n")
		.filter(Boolean)
		.sort();

	assert.deepEqual(members, [
		".env.example",
		".git/config",
		".git/objects/ab/cdef",
		".sbxignore",
		"notes/keep.md",
		"src/main.ts",
	]);
	assert.equal(files, members.length, "the reported file count is what was archived");
	assert.ok(tar.length > 0);
});

// A crafted 512-byte ustar header for one member, checksum computed for real (tar itself
// would reject a bad one, though validateTar/unpackTar never gets that far for these).
function tarHeader({ name, typeflag, linkname = "", size = 0 }) {
	const buf = Buffer.alloc(512);
	buf.write(name, 0, "utf8");
	buf.write("0000644\0", 100, "ascii");
	buf.write("0000000\0", 108, "ascii");
	buf.write("0000000\0", 116, "ascii");
	buf.write(`${size.toString(8).padStart(11, "0")}\0`, 124, "ascii");
	buf.write("00000000000\0", 136, "ascii");
	buf.fill(0x20, 148, 156); // chksum field: spaces while summing
	buf[156] = typeflag.charCodeAt(0);
	buf.write(linkname, 157, "utf8");
	buf.write("ustar\0", 257, "ascii");
	buf.write("00", 263, "ascii");
	let sum = 0;
	for (const b of buf) sum += b;
	buf.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, "ascii");
	return buf;
}

test("validateTar drops an escaping symlink, refuses a device node and a path that escapes", () => {
	const end = (h) => Buffer.concat([h, Buffer.alloc(1024)]);
	assert.deepEqual(validateTar(end(tarHeader({ name: "evil-link", typeflag: "2", linkname: "/etc/passwd" }))), []);
	assert.throws(() => validateTar(end(tarHeader({ name: "hard", typeflag: "1", linkname: "etc/passwd" }))), /hard link/);
	assert.throws(() => validateTar(tarHeader({ name: "dev", typeflag: "3" })), /character device/);
	assert.throws(() => validateTar(tarHeader({ name: "../../etc/passwd", typeflag: "0" })), /outside the destination/);
	assert.throws(() => validateTar(tarHeader({ name: "/etc/passwd", typeflag: "0" })), /outside the destination/);
});

test("validateTar accepts an ordinary regular-file member", () => {
	assert.doesNotThrow(() => validateTar(Buffer.concat([tarHeader({ name: "src/main.ts", typeflag: "0" }), Buffer.alloc(1024)])));
});

const END = Buffer.alloc(1024);
const tarOf = (...parts) => Buffer.concat([...parts, END]);
const member = (opts, body = "") => {
	const data = Buffer.alloc(Math.ceil(body.length / 512) * 512);
	data.write(body);
	return Buffer.concat([tarHeader({ size: body.length, ...opts }), data]);
};
const resum = (h) => {
	h.fill(0x20, 148, 156);
	const sum = h.subarray(0, 512).reduce((a, b) => a + b, 0);
	h.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, "ascii");
	return h;
};
const sized = (field) => {
	const h = member({ name: "a.txt", typeflag: "0" });
	h.fill(0, 124, 136);
	h.set(Buffer.from(field, "latin1"), 124);
	return resum(h);
};
const ok = () => member({ name: "ok.txt", typeflag: "0" }, "ok");
const link = () => member({ name: "link", typeflag: "2", linkname: "/etc" });

test("unpackTar rejects every archive it cannot account for, and writes nothing", async () => {
	const badSum = member({ name: "a", typeflag: "0" });
	badSum[0] = "b".charCodeAt(0);
	const cases = {
		"reviewer: non-octal size hides a symlink": [tarOf(ok(), sized("8          \0"), link()), /size field is not octal/],
		"size with trailing junk": [tarOf(sized("0000000001x\0")), /size field is not octal/],
		"size with an inner NUL": [tarOf(sized("0\x001\0")), /size field is not octal/],
		"base-256 size": [tarOf(sized("\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")), /base-256/],
		checksum: [tarOf(ok(), badSum), /checksum/],
		"no end marker": [ok(), /truncated/],
		"one zero block": [Buffer.concat([ok(), Buffer.alloc(512)]), /truncated/],
		"zero block then a member": [tarOf(ok(), Buffer.alloc(512), link()), /truncated/],
		"data cut short": [tarHeader({ name: "a", typeflag: "0", size: 4096 }), /truncated member/],
		"directory with data": [tarOf(member({ name: "d/", typeflag: "5" }, "x".repeat(512))), /directory with data/],
		"symlink then write through": [tarOf(ok(), member({ name: "link", typeflag: "2", linkname: "sub" }), member({ name: "link/passwd", typeflag: "0" }, "x")), /symlink/],
		"hard link to nothing": [tarOf(member({ name: "h", typeflag: "1", linkname: "ok.txt" })), /hard link/],
		"char device": [tarOf(member({ name: "d", typeflag: "3" })), /character device/],
		"block device": [tarOf(member({ name: "d", typeflag: "4" })), /block device/],
		FIFO: [tarOf(member({ name: "f", typeflag: "6" })), /FIFO/],
		"long name leaves": [tarOf(member({ name: "././@LongLink", typeflag: "L" }, "../x"), ok()), /outside the destination/],
		"long name without a member": [tarOf(member({ name: "././@LongLink", typeflag: "L" }, "x")), /without a member/],
		"GNU sparse": [tarOf(member({ name: "s", typeflag: "S" })), /sparse/],
		"PAX sparse": [tarOf(member({ name: "p", typeflag: "x" }, "22 GNU.sparse.major=1\n"), ok()), /sparse/],
		"PAX path leaves": [tarOf(member({ name: "p", typeflag: "x" }, "13 path=../x\n"), ok()), /outside the destination/],
		"PAX bad length": [tarOf(member({ name: "p", typeflag: "x" }, "99 path=a\n"), ok()), /malformed PAX/],
		"unknown type": [tarOf(member({ name: "z", typeflag: "Z" })), /special file/],
		absolute: [tarOf(ok(), member({ name: "/etc/x", typeflag: "0" })), /outside the destination/],
		"dot dot": [tarOf(ok(), member({ name: "a/../../x", typeflag: "0" })), /outside the destination/],
	};
	for (const [label, [tar, error]] of Object.entries(cases)) {
		const dest = await mkdtemp(join(tmpdir(), "sbx-bad-"));
		await assert.rejects(() => unpackTar(tar, dest), error, label);
		assert.deepEqual(await readdir(dest), [], label);
	}
});

test("unpackTar writes files, replaces a link instead of writing through it, and keeps existing files on request", async () => {
	const base = await mkdtemp(join(tmpdir(), "sbx-good-"));
	const dest = join(base, "dest");
	const outside = join(base, "outside");
	await mkdir(dest);
	await mkdir(outside);
	await writeFile(join(outside, "f"), "host");
	await symlink(join(outside, "f"), join(dest, "f"));
	await symlink(outside, join(dest, "d"));

	const tar = tarOf(member({ name: "./sub/", typeflag: "5" }), member({ name: "./sub/a", typeflag: "0" }, "new"), member({ name: "f", typeflag: "0" }, "evil"));
	await unpackTar(tar, dest, { keepExisting: true });
	assert.equal(await readFile(join(dest, "sub/a"), "utf8"), "new");
	assert.equal((await lstat(join(dest, "f"))).isSymbolicLink(), true);
	await unpackTar(tar, dest);
	assert.equal((await lstat(join(dest, "f"))).isSymbolicLink(), false);
	assert.equal(await readFile(join(outside, "f"), "utf8"), "host");

	const linked = tarOf(member({ name: "l", typeflag: "2", linkname: "sub/a" }), member({ name: "d", typeflag: "2", linkname: "sub" }));
	await unpackTar(linked, dest, { keepExisting: true });
	assert.equal(await readlink(join(dest, "l")), "sub/a");
	assert.equal(await readlink(join(dest, "d")), outside, "an existing link is kept");

	await assert.rejects(() => unpackTar(tarOf(member({ name: "d/x", typeflag: "0" }, "evil")), dest), /symlink/);
	await assert.rejects(() => unpackTar(tarOf(member({ name: "d/new/x", typeflag: "0" }, "evil")), dest), /symlink/);
	assert.deepEqual(await readdir(outside), ["f"]);
});

test("unpackTar reads what the system tar writes", async () => {
	const src = await mkdtemp(join(tmpdir(), "sbx-sys-"));
	const dest = await mkdtemp(join(tmpdir(), "sbx-sys-out-"));
	await mkdir(join(src, "a/b"), { recursive: true });
	await writeFile(join(src, "a/b/c.sh"), "x".repeat(2000), { mode: 0o755 });
	await unpackTar(execFileSync("tar", ["--format", "ustar", "-cf", "-", "-C", src, "."]), dest);
	assert.equal((await readFile(join(dest, "a/b/c.sh"), "utf8")).length, 2000);
	assert.equal((await lstat(join(dest, "a/b/c.sh"))).mode & 0o100, 0o100);
});

async function realTree(root, modules) {
	const long = `deep/${"d".repeat(60)}/${"e".repeat(60)}/${"f".repeat(120)}.txt`;
	await mkdir(join(root, long, ".."), { recursive: true });
	await writeFile(join(root, long), "long");
	await writeFile(join(root, "name with spaces ünïcode.txt"), "u");
	await writeFile(join(root, "run.sh"), "#!/bin/sh\n", { mode: 0o755 });
	await symlink("run.sh", join(root, "run-link"));
	await mkdir(join(root, "empty"));
	if (!modules) return;
	await mkdir(join(root, "node_modules/.bin"), { recursive: true });
	await mkdir(join(root, "node_modules/pkg/bin"), { recursive: true });
	await writeFile(join(root, "node_modules/pkg/bin/tool.js"), "t", { mode: 0o755 });
	await symlink("../pkg/bin/tool.js", join(root, "node_modules/.bin/tool"));
}

async function snapshot(root) {
	const out = {};
	for (const e of await readdir(root, { recursive: true, withFileTypes: true })) {
		const full = join(e.parentPath, e.name);
		const rel = full.slice(root.length + 1).normalize();
		if (e.isSymbolicLink()) out[rel] = `link ${await readlink(full)}`;
		else if (e.isDirectory()) out[rel] = "dir";
		else out[rel] = `file ${(await lstat(full)).mode & 0o111} ${await readFile(full, "utf8")}`;
	}
	return out;
}

for (const format of ["gnutar", "pax", "sdk"]) {
	test(`round trip of a real tree (${format})`, async (t) => {
		const src = await mkdtemp(join(tmpdir(), "sbx-tree-"));
		const dest = await mkdtemp(join(tmpdir(), "sbx-tree-out-"));
		await realTree(src, format !== "sdk");
		let tar;
		if (format === "sdk") tar = (await packWorkspace(src)).tar;
		else {
			try {
				tar = execFileSync("tar", [`--format=${format}`, "-cf", "-", "-C", src, "."], { env: { ...process.env, COPYFILE_DISABLE: "1" }, maxBuffer: 1 << 26, stdio: ["ignore", "pipe", "ignore"] });
			} catch {
				return t.skip(`this tar cannot write ${format}`);
			}
		}
		await unpackTar(tar, dest);
		assert.deepEqual(await snapshot(dest), await snapshot(src));
		await unpackTar(tar, dest);
		assert.deepEqual(await snapshot(dest), await snapshot(src), "a second pull over the same tree");
	});
}

test("a link that leaves the folder is skipped with what sits under it, and the rest is extracted", async () => {
	const sym = (name, linkname) => member({ name, typeflag: "2", linkname });
	const file = (name) => member({ name, typeflag: "0" }, "x");
	const dest = await mkdtemp(join(tmpdir(), "sbx-skip-"));
	const { skipped } = await unpackTar(
		tarOf(sym("abs", "/etc"), sym("up", "../.."), sym("here", "."), sym("sneaky", "here/.."), file("abs/passwd"), file("sneaky/x"), member({ name: "hard", typeflag: "1", linkname: "../ok.txt" }), sym("in", "ok.txt"), file("ok.txt")),
		dest,
	);
	assert.deepEqual(skipped.map((k) => k.path).sort(), ["abs", "abs/passwd", "hard", "sneaky", "sneaky/x", "up"]);
	assert.deepEqual((await readdir(dest)).sort(), ["here", "in", "ok.txt"]);
	assert.match(skippedNotice(skipped), /^6 link\(s\) that point outside the folder were not copied: .*, \.\.\.$/);
	assert.equal(skippedNotice([]), undefined);
});

test("packWorkspace keeps empty directories, and only what the rules allow", async () => {
	const src = await mkdtemp(join(tmpdir(), "sbx-empty-"));
	const dest = await mkdtemp(join(tmpdir(), "sbx-empty-out-"));
	await mkdir(join(src, "a/empty"), { recursive: true });
	await mkdir(join(src, "node_modules/empty"), { recursive: true });
	await unpackTar((await packWorkspace(src)).tar, dest);
	assert.deepEqual((await readdir(dest, { recursive: true })).sort(), ["a", "a/empty"]);
});

test("git hooks and config are not written, whatever the spelling; objects and refs are", async () => {
	const file = (name, body = "evil") => member({ name, typeflag: "0" }, body);
	const bad = [
		".git/hooks/pre-commit", ".git/config", ".git/config.worktree", ".git/modules/m/hooks/post-checkout", ".git/modules/m/config",
		".git/info/attributes", ".git/commondir", "sub/.GIT/Hooks/pre-push", "a/.git", ".g\u200cit/config", ".git/hoo\u212as/x",
		".git/rebase-merge/git-rebase-todo", ".git/rebase-apply/next", ".git/sequencer/todo", ".git/worktrees/w/gitdir", ".git/anything", ".git/refs/x/.git/config",
	];
	const good = [
		".git/objects/ab/cd", ".git/refs/heads/main", ".git/logs/HEAD", ".git/HEAD", ".git/index", ".git/packed-refs", ".git/info/exclude",
		".git/modules/m/HEAD", ".git/worktrees/w/index", "config", "hooks/x", ".gitignore",
	];
	const dest = await mkdtemp(join(tmpdir(), "sbx-git-"));
	await mkdir(join(dest, ".git/hooks"), { recursive: true });
	await writeFile(join(dest, ".git/hooks/pre-commit"), "mine");
	const tar = tarOf(...[...bad, ...good].map((n) => file(n)), member({ name: "b/.git", typeflag: "2", linkname: "../fake" }));
	const { skipped } = await unpackTar(tar, dest);
	assert.deepEqual(skipped.map((k) => k.path).sort(), [...bad, "b/.git"].sort());
	assert.ok(skipped.every((k) => k.reason === "git"));
	assert.equal(await readFile(join(dest, ".git/hooks/pre-commit"), "utf8"), "mine");
	for (const n of good) assert.equal(await readFile(join(dest, n), "utf8"), "evil", n);
	await assert.rejects(() => lstat(join(dest, ".git/config")));
	assert.match(skippedNotice(skipped), /^18 git hook, config or state file\(s\) were not copied/);

	// A download of `.git` itself can still change it.
	assert.equal((await unpackTar(tarOf(file("config")), join(dest, ".git"))).skipped.length, 1);
	await writeFile(join(dest, ".git/config"), "evil");
	assert.equal((await unpackTar(tarOf(file(".git/config")), dest)).skipped.length, 0);
	assert.equal((await unpackTar(tar, dest, { allowGitConfig: true }).catch(() => ({ skipped: [] }))).skipped.length, 0);
	assert.equal(await readFile(join(dest, ".git/hooks/pre-commit"), "utf8"), "evil");
});

test("a local file the upload leaves out is kept; a new one and an uploaded one are written", async () => {
	const file = (name, body) => member({ name, typeflag: "0" }, body);
	const dest = await mkdtemp(join(tmpdir(), "sbx-local-"));
	await mkdir(join(dest, "build"));
	await mkdir(join(dest, "real"));
	for (const [name, body] of [[".env", "mine"], ["build/out", "mine"], ["app.js", "old"], [".sbxignore", "notes.txt\n"], ["notes.txt", "mine"], ["same.log", "x"]]) await writeFile(join(dest, name), body);
	await symlink("real", join(dest, "node_modules"));
	const tar = tarOf(file(".ENV", "theirs"), file("build/out", "theirs"), file("build/new", "theirs"), file("app.js", "new"), file("notes.txt", "theirs"), file("same.log", "x"), member({ name: "node_modules/", typeflag: "5" }), file("node_modules/p", "theirs"));
	const { skipped, written } = await unpackTar(tar, dest);
	assert.deepEqual(skipped.map((k) => `${k.reason} ${k.path}`).sort(), ["local .ENV", "local build/out", "local node_modules", "local node_modules/p", "local notes.txt"]);
	assert.equal(written, 2);
	for (const [name, body] of [[".env", "mine"], ["build/out", "mine"], ["build/new", "theirs"], ["app.js", "new"], ["notes.txt", "mine"]]) assert.equal(await readFile(join(dest, name), "utf8"), body, name);
	assert.match(skippedNotice(skipped), /5 file\(s\) kept your local copy/);
	await unpackTar(tarOf(file(".env", "theirs")), dest, { overwriteIgnored: true });
	assert.equal(await readFile(join(dest, ".env"), "utf8"), "theirs");
	assert.deepEqual((await readdir(dest)).filter((n) => n.startsWith(".sbx-pull")), []);
});

test("a hard link is only made to a file this extraction wrote", async () => {
	const dest = await mkdtemp(join(tmpdir(), "sbx-hard-"));
	await mkdir(join(dest, ".git"));
	await writeFile(join(dest, ".git/config"), "secret");
	const hard = member({ name: "x", typeflag: "1", linkname: ".git/config" });
	const { skipped } = await unpackTar(tarOf(member({ name: ".git/config", typeflag: "0" }, "theirs"), hard), dest);
	assert.deepEqual(skipped.map((k) => `${k.reason} ${k.path}`), ["git .git/config", "link x"]);
	await assert.rejects(() => lstat(join(dest, "x")));
});

test("a write that fails leaves the old file", async () => {
	const dest = await mkdtemp(join(tmpdir(), "sbx-atomic-"));
	await writeFile(join(dest, "a"), "old");
	const archive = tarOf(member({ name: "a", typeflag: "0" }, "new"));
	// The member data cannot be read, as after a disk or network fault.
	const broken = { length: archive.length, subarray: (s, e) => (s === 512 && e === 515 ? assert.fail("read failed") : archive.subarray(s, e)) };
	await assert.rejects(() => unpackTar(broken, dest), /read failed/);
	assert.equal(await readFile(join(dest, "a"), "utf8"), "old");
	assert.deepEqual(await readdir(dest), ["a"]);
});
