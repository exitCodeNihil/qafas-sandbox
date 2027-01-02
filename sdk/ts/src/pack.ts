// Packing a workspace for a remote sandbox (docs/security.md M32).
//
// Only the remote tier copies the workspace; the local tiers share it. What
// crosses the wire is therefore worth minimising, both for the upload and
// because a credential that never leaves the host cannot leak from the sandbox.
// Git history *is* sent (`.git/objects` included): agents rebase, bisect and log.
//
// The list below is the floor. A workspace can exclude more with `.sbxignore` in
// its root: one glob per line, `#` comments, `!` to un-exclude, a trailing `/`
// for directories only, a `/` anywhere to anchor to the workspace root.

import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { closeSync, fstatSync, openSync, readSync } from "node:fs";
import { lstat, mkdir, readdir, readFile, readlink, realpath, rename, rm, rmdir, symlink, utimes, writeFile } from "node:fs/promises";
import { dirname, join, sep } from "node:path";
import type { Readable } from "node:stream";

/** Never uploaded. Build output and caches (big, reproducible) then secrets (small, catastrophic). */
export const DEFAULT_IGNORE = [
	"node_modules",
	".venv",
	"venv",
	"__pycache__",
	"target",
	"dist",
	"build",
	".next",
	".cache",
	"*.log",
	".env",
	".env.*",
	"!.env.example",
	"*.pem",
	"*.key",
	"id_rsa*",
	".aws",
	".ssh",
	".gnupg",
	".netrc",
	".npmrc",
	".pypirc",
	"credentials*",
	"secrets*",
];

interface Rule {
	re: RegExp;
	dirOnly: boolean;
	anchored: boolean;
	negate: boolean;
}

function compile(line: string): Rule | undefined {
	let p = line.trim();
	if (!p || p.startsWith("#")) return undefined;
	const negate = p.startsWith("!");
	if (negate) p = p.slice(1);
	const dirOnly = p.endsWith("/");
	if (dirOnly) p = p.slice(0, -1);
	const anchored = p.includes("/"); // a `/` anywhere anchors to the workspace root
	if (p.startsWith("/")) p = p.slice(1);
	if (!p) return undefined;
	const re = new RegExp(`^${p.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "[^/]*").replace(/\?/g, "[^/]")}$`);
	return { re, dirOnly, anchored, negate };
}

export function compileIgnore(lines: string[]): Rule[] {
	return lines.map(compile).filter((r): r is Rule => r !== undefined);
}

/** Last matching rule wins, so `!.env.example` survives `.env.*`. */
export function isIgnored(rules: Rule[], relPath: string, isDir: boolean): boolean {
	const name = relPath.slice(relPath.lastIndexOf("/") + 1);
	let ignored = false;
	for (const r of rules) {
		if (r.dirOnly && !isDir) continue;
		if (r.re.test(r.anchored ? relPath : name)) ignored = !r.negate;
	}
	return ignored;
}

async function uploadRules(cwd: string, fold: (s: string) => string): Promise<(path: string, isDir: boolean) => boolean> {
	const sbxignore = await readFile(join(cwd, ".sbxignore"), "utf8").catch(() => "");
	const rules = compileIgnore([...DEFAULT_IGNORE, ...sbxignore.split("\n")].map(fold));
	return (path, isDir) => {
		const parts = fold(path).split("/");
		return parts.some((_, i) => isIgnored(rules, parts.slice(0, i + 1).join("/"), isDir || i < parts.length - 1));
	};
}

/** False when the upload rules leave out the path or a parent directory. */
export async function workspaceFilter(cwd: string): Promise<(path: string, isDir: boolean) => boolean> {
	const excluded = await uploadRules(cwd, (s) => s);
	return (path, isDir) => !excluded(path, isDir);
}

// Ignore case, so `.ENV` cannot replace `.env`.
const excludedFromUpload = (cwd: string) => uploadRules(cwd, (s) => s.toLowerCase());

/** Every path under `root` that survives the rules, relative to `root`, sorted by discovery. */
export async function listWorkspace(root: string, rules: Rule[]): Promise<string[]> {
	const out: string[] = [];
	const walk = async (rel: string): Promise<void> => {
		const entries = await readdir(rel ? join(root, rel) : root, { withFileTypes: true });
		if (rel && !entries.length) out.push(rel);
		for (const e of entries) {
			const path = rel ? `${rel}/${e.name}` : e.name;
			const isDir = e.isDirectory();
			if (isIgnored(rules, path, isDir)) continue;
			if (isDir) await walk(path);
			else out.push(path);
		}
	};
	await walk("");
	return out;
}

export interface Packed {
	tar: Buffer;
	files: number;
}

/**
 * Tars `cwd` minus everything the rules exclude.
 *
 * design: shells out to the host's own `tar` rather than adding a JS tar
 * dependency; the file list goes in on stdin (NUL separated) so no filename can
 * be misread as an option. Swap for the `tar` npm package if this ever has to
 * run somewhere without a `tar` binary on PATH.
 */
export async function packWorkspace(cwd: string, extraIgnore: string[] = []): Promise<Packed> {
	const sbxignore = await readFile(join(cwd, ".sbxignore"), "utf8").catch(() => "");
	const rules = compileIgnore([...DEFAULT_IGNORE, ...sbxignore.split("\n"), ...extraIgnore]);
	const files = await listWorkspace(cwd, rules);
	const tar = await runTar(cwd, files);
	return { tar, files: files.length };
}

export interface PackedStream {
	/** `tar`'s stdout; the caller must read it to the end (e.g. as a fetch body) before
	 * the underlying process is done — nothing here buffers it. */
	stream: Readable;
	files: number;
}

/**
 * Streaming counterpart to `packWorkspace`: same ignore rules and file list, but hands
 * back `tar`'s stdout directly instead of collecting it into a `Buffer` — for
 * `upload()`'s directory case, so a multi-GiB workspace never sits fully in memory.
 */
export async function packWorkspaceStream(cwd: string, extraIgnore: string[] = []): Promise<PackedStream> {
	const sbxignore = await readFile(join(cwd, ".sbxignore"), "utf8").catch(() => "");
	const rules = compileIgnore([...DEFAULT_IGNORE, ...sbxignore.split("\n"), ...extraIgnore]);
	const files = await listWorkspace(cwd, rules);
	const child = spawn("tar", ["-cf", "-", "-C", cwd, "--no-recursion", "--null", "-T", "-"], TAR_ENV);
	const errs: Buffer[] = [];
	child.stderr.on("data", (d: Buffer) => errs.push(d));
	child.on("close", (code) => {
		if (code !== 0) child.stdout.destroy(new Error(`tar exit ${code}: ${Buffer.concat(errs).toString().trim()}`));
	});
	child.stdin.on("error", () => {}); // a reader that aborts early closes stdin's pipe; runTar's buffered path has no analogous consumer to abort early
	child.stdin.end(files.length ? `${files.join("\0")}\0` : "");
	return { stream: child.stdout, files: files.length };
}

const TAR_BLOCK = 512;
// Without this, macOS tar adds an `._name` member for files with extended attributes.
const TAR_ENV = { env: { ...process.env, COPYFILE_DISABLE: "1" } };

const TAR_TYPES: Record<string, string> = {
	"3": "character device",
	"4": "block device",
	"6": "FIFO",
	S: "GNU sparse file",
};

export type TarSource = Pick<Buffer, "length" | "subarray">;

export interface TarMember {
	path: string;
	type: "file" | "dir" | "symlink";
	link: string;
	mode: number;
	mtime: number;
	size: number;
	/** Hard links only: the member that this copies. */
	hardlink?: string;
	data: Buffer;
	chunks: () => Iterable<Buffer>;
}

const refuse = (why: string): Error => new Error(`refusing to extract tar: ${why}`);
const outside = (path: string): Error => new Error(`refusing to extract tar member outside the destination: ${path}`);

function tarField(header: Buffer, offset: number, length: number): string {
	const raw = header.subarray(offset, offset + length);
	const nul = raw.indexOf(0);
	return (nul === -1 ? raw : raw.subarray(0, nul)).toString("utf8");
}

function tarOctal(header: Buffer, offset: number, length: number, what: string): number {
	if (header[offset] & 0x80) throw refuse(`base-256 ${what} field not supported`);
	const s = header.toString("latin1", offset, offset + length).replace(/^[\0 ]+|[\0 ]+$/g, "");
	if (!/^[0-7]*$/.test(s)) throw refuse(`${what} field is not octal`);
	return s ? Number.parseInt(s, 8) : 0;
}

/** PAX values can hold any byte, so parse by length. */
function paxRecords(data: Buffer): [string, string][] {
	const out: [string, string][] = [];
	for (let at = 0; at < data.length; ) {
		const space = data.indexOf(0x20, at);
		const digits = data.toString("latin1", at, space);
		const end = at + Number(digits);
		if (space < 0 || !/^[0-9]+$/.test(digits) || end <= space + 1 || end > data.length || data[end - 1] !== 0x0a) throw refuse("malformed PAX record");
		const eq = data.indexOf(0x3d, space);
		if (eq < 0 || eq >= end) throw refuse("malformed PAX record");
		out.push([data.toString("utf8", space + 1, eq), data.toString("utf8", eq + 1, end - 1)]);
		at = end;
	}
	return out;
}

export interface Skipped {
	path: string;
	/** `local`: your copy stays. `link`: a hard link to a file that was not copied. */
	reason: "outside" | "git" | "local" | "link";
}

/** Compare names as case-insensitive file systems and HFS+ do. */
const gitName = (s: string): string => s.replace(/[\u200c-\u200f\u202a-\u202e\u206a-\u206f\ufeff]/g, "").toUpperCase().toLowerCase();

// Git only reads this data; other `.git` files can make it run commands.
const GIT_DATA_FILES = ["head", "orig_head", "fetch_head", "merge_head", "cherry_pick_head", "revert_head", "index", "packed-refs", "shallow", "description", "commit_editmsg", "merge_msg"];
const GIT_DATA_DIRS = ["objects", "refs", "logs"];

function gitSensitive(parts: string[], type: TarMember["type"]): boolean {
	const p = parts.map(gitName);
	const at = p.indexOf(".git");
	if (at < 0) return false;
	// A `.git` file or link redirects the repository.
	if (p[p.length - 1] === ".git") return type !== "dir";
	let after = p.slice(at + 1);
	if (type === "symlink" || after.includes(".git")) return true;
	while (after.length > 1 && (after[0] === "modules" || after[0] === "worktrees")) after = after.slice(2);
	const [top, next] = after;
	if (type === "dir") return !(top === undefined || [...GIT_DATA_DIRS, "info", "modules", "worktrees"].includes(top));
	if (after.length === 1) return !GIT_DATA_FILES.includes(top);
	return !(GIT_DATA_DIRS.includes(top) || (after.length === 2 && top === "info" && (next === "exclude" || next === "refs")));
}

const segments = (path: string): string[] => path.split("/").filter((p) => p && p !== ".");
// Ignore case, because the destination file system can ignore it.
const key = (parts: string[]): string => parts.join("/").toLowerCase();

function leaves(m: TarMember, links: Set<string>): boolean {
	if (!m.link || m.link.startsWith("/")) return true;
	const stack = m.path.split("/").slice(0, -1);
	let crossed = false;
	for (const s of segments(m.link)) {
		if (s === "..") {
			// After a symlink, `..` does not mean what the text says.
			if (crossed || !stack.length) return true;
			stack.pop();
		} else {
			stack.push(s);
			crossed ||= links.has(key(stack));
		}
	}
	return false;
}

function checkLinks(members: TarMember[], skipped: Skipped[]): TarMember[] {
	const symlinks = members.filter((m) => m.type === "symlink");
	const links = new Set(symlinks.map((m) => m.path.toLowerCase()));
	const out = new Set(symlinks.filter((m) => leaves(m, links)).map((m) => m.path.toLowerCase()));
	return members.filter((m) => {
		const parts = m.path.split("/");
		const parents = parts.slice(0, -1).map((_, i) => key(parts.slice(0, i + 1)));
		if (!parents.some((p) => out.has(p))) {
			if (parents.some((p) => links.has(p))) throw refuse(`${m.path} is written through a symlink`);
			if (m.type !== "symlink" && links.has(key(parts))) throw refuse(`${m.path} is both a symlink and not`);
			if (!out.has(key(parts))) return true;
		}
		skipped.push({ path: m.path, reason: "outside" });
		return false;
	});
}

/** Throws on any member it cannot account for, so no member can skip the checks. */
export function validateTar(tar: TarSource): TarMember[] {
	return parseTar(tar).members;
}

function parseTar(tar: TarSource): { members: TarMember[]; skipped: Skipped[] } {
	const members: TarMember[] = [];
	const skipped: Skipped[] = [];
	const files = new Map<string, { start: number; size: number; mode: number }>();
	/** Applies to the next member only. */
	let next: { path?: string; linkpath?: string; size?: number } = {};
	const override = <K extends keyof typeof next>(k: K, v: (typeof next)[K]) => {
		if (next[k] !== undefined) throw refuse(`two overrides of one member's ${k}`);
		next[k] = v;
	};
	const zero = (at: number) => at + TAR_BLOCK <= tar.length && tar.subarray(at, at + TAR_BLOCK).every((b) => b === 0);
	for (let pos = 0; ; ) {
		if (pos + TAR_BLOCK > tar.length) throw refuse("truncated: no end-of-archive marker");
		if (zero(pos)) {
			if (!zero(pos + TAR_BLOCK)) throw refuse("truncated: incomplete end-of-archive marker");
			if (Object.keys(next).length) throw refuse("extended header without a member");
			return { members: checkLinks(members, skipped), skipped };
		}
		const header = tar.subarray(pos, pos + TAR_BLOCK);
		let sum = 0;
		for (let i = 0; i < TAR_BLOCK; i++) sum += i >= 148 && i < 156 ? 0x20 : header[i];
		if (sum !== tarOctal(header, 148, 8, "checksum")) throw refuse("header checksum does not match");

		const type = String.fromCharCode(header[156]);
		const meta = type === "L" || type === "K" || type === "x" || type === "g";
		const size = (!meta ? next.size : undefined) ?? tarOctal(header, 124, 12, "size");
		const start = pos + TAR_BLOCK;
		pos = start + Math.ceil(size / TAR_BLOCK) * TAR_BLOCK;
		if (pos > tar.length) throw refuse("truncated member");
		let at = { start, size };

		if (type === "L" || type === "K") {
			override(type === "L" ? "path" : "linkpath", tarField(tar.subarray(start, start + size), 0, size));
			continue;
		}
		if (type === "x" || type === "g") {
			for (const [k, v] of paxRecords(tar.subarray(start, start + size))) {
				if (k.startsWith("GNU.sparse")) throw refuse("member is a GNU sparse file");
				if (type === "g") continue;
				if (k === "path" || k === "linkpath") override(k, v);
				else if (k === "size") {
					if (!/^[0-9]+$/.test(v)) throw refuse("size field is not decimal");
					override("size", Number(v));
				}
			}
			continue;
		}

		const name = tarField(header, 0, 100);
		// Only a POSIX header has a prefix; GNU keeps timestamps there.
		const prefix = header.toString("latin1", 257, 263) === "ustar\0" ? tarField(header, 345, 155) : "";
		const full = next.path ?? (prefix ? `${prefix}/${name}` : name);
		const link = next.linkpath ?? tarField(header, 157, 100);
		next = {};
		if (full.startsWith("/") || full.includes("\0") || full.split("/").includes("..")) throw outside(full);
		if (!["0", "\0", "1", "2", "5"].includes(type)) throw refuse(`member is a ${TAR_TYPES[type] ?? "special file"}: ${full}`);

		const dir = type === "5" || ((type === "0" || type === "\0") && full.endsWith("/"));
		if (size !== 0 && (dir || type === "1" || type === "2")) throw refuse(`link or directory with data: ${full}`);
		const path = segments(full).join("/");
		if (!path) {
			if (dir) continue;
			throw refuse("member without a name");
		}
		let mode = tarOctal(header, 100, 8, "mode");
		let hardlink: string | undefined;
		if (type === "1") {
			if (link.startsWith("/") || link.split("/").includes("..") || skipped.some((k) => k.path === segments(link).join("/"))) {
				skipped.push({ path, reason: "outside" });
				continue;
			}
			hardlink = segments(link).join("/");
			const target = files.get(hardlink);
			if (!target) throw refuse(`hard link to something not extracted before it: ${path} -> ${link}`);
			at = target;
			mode = target.mode;
		}
		const { start: from, size: length } = at;
		const member: TarMember = {
			path,
			type: dir ? "dir" : type === "2" ? "symlink" : "file",
			link: type === "2" ? link : "",
			mode,
			mtime: tarOctal(header, 136, 12, "mtime"),
			size: length,
			hardlink,
			get data() {
				return tar.subarray(from, from + length);
			},
			*chunks() {
				for (let i = 0; i < length; i += 1 << 20) yield tar.subarray(from + i, from + Math.min(length, i + (1 << 20)));
			},
		};
		if (member.link.includes("\0")) throw refuse(`link name with a NUL: ${path}`);
		if (member.type === "file") files.set(path, { start: from, size: length, mode });
		else files.delete(path);
		members.push(member);
	}
}

/** Use no system `tar`, so no second parser reads members that the checks did not see. */
export async function unpackTar(
	tar: TarSource,
	destDir: string,
	opts: {
		keepExisting?: boolean;
		filter?: (path: string, isDir: boolean) => boolean;
		allowGitConfig?: boolean;
		/** Replace local files that the upload leaves out. */
		overwriteIgnored?: boolean;
		/** Its `.sbxignore` says what the upload leaves out; default `destDir`. */
		ignoreFrom?: string;
	} = {},
): Promise<{ skipped: Skipped[]; written: number }> {
	const parsed = parseTar(tar);
	const { skipped } = parsed;
	const root = await realpath(destDir);
	const at = (path: string) => lstat(path).catch(() => undefined);
	const same = async (m: TarMember): Promise<boolean> => {
		const target = join(root, m.path);
		const st = await at(target);
		if (!st) return false;
		if (m.type === "dir") return st.isDirectory();
		if (m.type === "symlink") return st.isSymbolicLink() && (await readlink(target)) === m.link;
		return st.isFile() && st.size === m.size && m.data.equals(await readFile(target));
	};
	const excluded = opts.overwriteIgnored ? undefined : await excludedFromUpload(opts.ignoreFrom ?? root);
	/** The local path to keep, if the member replaces a file that was not uploaded. */
	const localOnly = async (m: TarMember): Promise<boolean> => {
		const parts = m.path.split("/");
		for (let i = 1; i <= parts.length; i++) {
			const sub = parts.slice(0, i).join("/");
			const last = i === parts.length;
			const st = await at(join(root, sub));
			if (!st) return false;
			if (st.isDirectory() && (!last || m.type === "dir")) continue;
			if (excluded?.(sub, !last || m.type === "dir")) return true;
		}
		return false;
	};
	const members: TarMember[] = [];
	for (const m of parsed.members) {
		if (opts.filter && !opts.filter(m.path, m.type === "dir")) continue;
		if (!opts.allowGitConfig && gitSensitive(join(root, m.path).split(sep), m.type)) {
			if (m.type !== "dir" && !(await same(m))) skipped.push({ path: m.path, reason: "git" });
		} else if (!opts.keepExisting && (await localOnly(m))) {
			if (!(await same(m))) skipped.push({ path: m.path, reason: "local" });
		} else members.push(m);
	}
	const reachable = async (m: TarMember): Promise<boolean> => {
		const parts = m.path.split("/");
		let path = root;
		for (const part of m.type === "dir" ? parts : parts.slice(0, -1)) {
			path = join(path, part);
			const st = await at(path);
			if (!st) return true;
			if (st.isSymbolicLink() || (opts.keepExisting && !st.isDirectory())) return false;
		}
		return true;
	};
	const through = (m: TarMember) => refuse(`${m.path} goes through a symlink on disk`);
	if (!opts.keepExisting) {
		for (const m of members) {
			if (!(await reachable(m))) throw through(m);
			const target = join(root, m.path);
			if (m.type !== "dir" && (await at(target))?.isDirectory() && (await readdir(target)).length) {
				throw refuse(`${m.path} would replace a directory that is not empty`);
			}
		}
	}
	const wrote = new Set<string>();
	for (const m of members) {
		if (!(await reachable(m))) {
			if (opts.keepExisting) continue;
			throw through(m);
		}
		const target = join(root, m.path);
		const st = await at(target);
		if (st && opts.keepExisting) continue;
		// Rename a new file, so the old content stays until the new one is complete.
		const temp = join(dirname(target), `.sbx-pull-${randomBytes(6).toString("hex")}`);
		if (m.type === "dir") {
			if (st && !st.isDirectory()) {
				await rename(target, temp);
				await mkdir(target).catch(async (err) => {
					await rename(temp, target);
					throw err;
				});
				await rm(temp);
			} else await mkdir(target, { recursive: true });
			continue;
		}
		if (m.hardlink !== undefined && !wrote.has(m.hardlink)) {
			skipped.push({ path: m.path, reason: "link" });
			continue;
		}
		await mkdir(dirname(target), { recursive: true });
		try {
			if (m.type === "symlink") await symlink(m.link, temp);
			else {
				await writeFile(temp, m.chunks(), { flag: "wx", mode: m.mode & 0o777 });
				await utimes(temp, m.mtime, m.mtime);
			}
			if (st?.isDirectory()) await rmdir(target);
			await rename(temp, target);
		} catch (err) {
			await rm(temp, { force: true });
			throw err;
		}
		wrote.add(m.path);
	}
	return { skipped, written: wrote.size };
}

/** For a large archive, so memory never holds all of it. */
export async function unpackTarFile(file: string, destDir: string, opts?: Parameters<typeof unpackTar>[2]): Promise<{ skipped: Skipped[]; written: number }> {
	const fd = openSync(file, "r");
	try {
		const source: TarSource = {
			length: fstatSync(fd).size,
			subarray: (start = 0, end = 0) => {
				const out = Buffer.alloc(Math.max(0, end - start));
				for (let done = 0; done < out.length; ) done += readSync(fd, out, done, out.length - done, start + done);
				return out;
			},
		};
		return await unpackTar(source, destDir, opts);
	} finally {
		closeSync(fd);
	}
}

export function skippedNotice(skipped: Skipped[]): string | undefined {
	const line = (reason: Skipped["reason"], what: string) => {
		const paths = skipped.filter((k) => k.reason === reason).map((k) => k.path);
		return paths.length ? `${paths.length} ${what}: ${paths.slice(0, 3).join(", ")}${paths.length > 3 ? ", ..." : ""}` : undefined;
	};
	const lines = [
		line("outside", "link(s) that point outside the folder were not copied"),
		line("git", "git hook, config or state file(s) were not copied (git could run them here)"),
		line("local", "file(s) kept your local copy (the upload leaves them out)"),
		line("link", "hard link(s) to a file that was not copied were skipped"),
	];
	return lines.filter(Boolean).join("; ") || undefined;
}

function runTar(cwd: string, files: string[]): Promise<Buffer> {
	return new Promise((resolve, reject) => {
		const child = spawn("tar", ["-cf", "-", "-C", cwd, "--no-recursion", "--null", "-T", "-"], TAR_ENV);
		const chunks: Buffer[] = [];
		const errs: Buffer[] = [];
		child.stdout.on("data", (d: Buffer) => chunks.push(d));
		child.stderr.on("data", (d: Buffer) => errs.push(d));
		child.on("error", reject);
		child.on("close", (code) =>
			code === 0
				? resolve(Buffer.concat(chunks))
				: reject(new Error(`tar exit ${code}: ${Buffer.concat(errs).toString().trim()}`)),
		);
		child.stdin.on("error", reject);
		child.stdin.end(files.length ? `${files.join("\0")}\0` : "");
	});
}
