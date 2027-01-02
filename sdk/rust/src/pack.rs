//! Workspace tar: what a `remote` (microVM) sandbox gets instead of a bind mount, and what
//! `upload`/`download` move. The ignore engine is the one in `sdk/python` and `sdk/ts/src/pack.ts`
//! (anchored, directory-only, negated rules; last match wins) so every SDK excludes the same
//! files. The one thing this must never do is upload a credential.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::{Error, Result};

/// Never uploaded: build output and caches (big, reproducible), then secrets (small, catastrophic).
pub const DEFAULT_IGNORE: &[&str] = &[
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

struct Rule {
    pat: Vec<char>,
    dir_only: bool,
    anchored: bool,
    negate: bool,
}

/// Mirrors `_compile_ignore_rule`: `#` comments, `!` re-includes, a trailing `/` for directories
/// only, a `/` anywhere anchors the pattern to the workspace root instead of the basename.
fn compile(line: &str) -> Option<Rule> {
    let mut p = line.trim();
    if p.is_empty() || p.starts_with('#') {
        return None;
    }
    let negate = p.starts_with('!');
    if negate {
        p = &p[1..];
    }
    let dir_only = p.ends_with('/');
    if dir_only {
        p = &p[..p.len() - 1];
    }
    let anchored = p.contains('/');
    p = p.strip_prefix('/').unwrap_or(p);
    if p.is_empty() {
        return None;
    }
    Some(Rule { pat: p.chars().collect(), dir_only, anchored, negate })
}

/// `*` is `[^/]*`, `?` is `[^/]`, everything else literal; the whole string must match.
// ponytail: backtracking, exponential in the number of `*` in one rule; fine for ignore lines,
// swap for the two-pointer form if someone ever writes a pathological pattern.
fn glob(p: &[char], s: &[char]) -> bool {
    match p.first() {
        None => s.is_empty(),
        Some('*') => {
            let mut i = 0;
            loop {
                if glob(&p[1..], &s[i..]) {
                    return true;
                }
                if i < s.len() && s[i] != '/' {
                    i += 1;
                } else {
                    return false;
                }
            }
        }
        Some('?') => s.first().is_some_and(|c| *c != '/') && glob(&p[1..], &s[1..]),
        Some(c) => s.first() == Some(c) && glob(&p[1..], &s[1..]),
    }
}

/// Last matching rule wins, so `!.env.example` survives `.env.*`.
fn is_ignored(rules: &[Rule], rel: &str, is_dir: bool) -> bool {
    let name: Vec<char> = rel.rsplit('/').next().unwrap_or(rel).chars().collect();
    let full: Vec<char> = rel.chars().collect();
    let mut ignored = false;
    for r in rules {
        if r.dir_only && !is_dir {
            continue;
        }
        if glob(&r.pat, if r.anchored { &full } else { &name }) {
            ignored = !r.negate;
        }
    }
    ignored
}

fn join_rel(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_owned()
    } else {
        format!("{dir}/{name}")
    }
}

struct Entry {
    name: String,
    path: PathBuf,
}

/// Tar of `cwd` (relative `/`-separated names; symlinks kept as links and never followed)
/// honouring `DEFAULT_IGNORE`, `<cwd>/.sbxignore` and `extra_ignore`.
// ponytail: buffers the whole tar in memory and skips sockets/fifos; stream the body into the
// request if a very large workspace upload ever needs it.
pub fn pack_workspace(cwd: impl AsRef<Path>, extra_ignore: &[&str]) -> Result<Vec<u8>> {
    let cwd = cwd.as_ref();
    let mut lines: Vec<String> = DEFAULT_IGNORE.iter().map(|s| s.to_string()).collect();
    if let Ok(b) = fs::read(cwd.join(".sbxignore")) {
        lines.extend(String::from_utf8_lossy(&b).lines().map(str::to_owned));
    }
    lines.extend(extra_ignore.iter().map(|s| s.to_string()));
    let rules: Vec<Rule> = lines.iter().filter_map(|l| compile(l)).collect();

    let mut b = tar::Builder::new(Vec::new());
    b.follow_symlinks(false);
    walk(cwd, "", &rules, &mut b)?;
    Ok(b.into_inner()?)
}

fn walk(dir: &Path, rel_dir: &str, rules: &[Rule], b: &mut tar::Builder<Vec<u8>>) -> Result<()> {
    let (mut link_dirs, mut files, mut dirs) = (Vec::new(), Vec::new(), Vec::new());
    for e in fs::read_dir(dir)? {
        let e = e?;
        let ft = e.file_type()?;
        let ent = Entry { name: e.file_name().to_string_lossy().into_owned(), path: e.path() };
        if ft.is_symlink() {
            // Like os.walk: a link to a directory is listed as a directory (for the dir-only
            // rules), a link to a file or a dangling one as a file. Either way it is stored as a link.
            if fs::metadata(&ent.path).is_ok_and(|m| m.is_dir()) {
                link_dirs.push(ent)
            } else {
                files.push(ent)
            }
        } else if ft.is_dir() {
            dirs.push(ent)
        } else if ft.is_file() {
            files.push(ent)
        }
    }
    if !rel_dir.is_empty() && link_dirs.is_empty() && files.is_empty() && dirs.is_empty() {
        b.append_dir(rel_dir, dir)?;
    }
    for v in [&mut link_dirs, &mut files, &mut dirs] {
        v.sort_by(|a, b| a.name.cmp(&b.name));
    }
    for e in &link_dirs {
        let rel = join_rel(rel_dir, &e.name);
        if !is_ignored(rules, &rel, true) {
            b.append_path_with_name(&e.path, &rel)?;
        }
    }
    for e in &files {
        let rel = join_rel(rel_dir, &e.name);
        if !is_ignored(rules, &rel, false) {
            b.append_path_with_name(&e.path, &rel)?;
        }
    }
    for e in &dirs {
        let rel = join_rel(rel_dir, &e.name);
        if !is_ignored(rules, &rel, true) {
            walk(&e.path, &rel, rules, b)?;
        }
    }
    Ok(())
}

/// Lexical `..`/`.` resolution, no filesystem access (Python's `os.path.normpath`).
pub(crate) fn lexclean(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !p.has_root() {
                    out.push("..");
                }
            }
            c => out.push(c.as_os_str()),
        }
    }
    out
}

/// Python's `os.path.abspath`: relative paths are taken from the current directory.
pub(crate) fn abspath(p: &Path) -> PathBuf {
    let full = if p.is_absolute() { p.to_path_buf() } else { std::env::current_dir().unwrap_or_default().join(p) };
    lexclean(&full)
}

/// Extracts a tar (as produced by `pack_workspace` / `download_tar`) into `dest`, refusing any
/// member, symlink target or hardlink target that would land outside it. Defence in depth: the
/// tar is the response to our own request, but a compromised host is exactly who this guards against.
pub fn unpack_tar(data: &[u8], dest: impl AsRef<Path>) -> Result<()> {
    unpack_tar_with(data, dest, false, false)
}

/// `allow_git_config` writes all of `.git`; `overwrite_ignored` replaces unuploaded local files.
pub fn unpack_tar_with(
    data: &[u8],
    dest: impl AsRef<Path>,
    allow_git_config: bool,
    overwrite_ignored: bool,
) -> Result<()> {
    let skipped = unpack(data, dest.as_ref(), allow_git_config, overwrite_ignored)?;
    for (reason, what) in [
        ("outside", "link(s) that point outside the folder were not copied"),
        ("git", "git hook, config or state file(s) were not copied"),
        ("local", "local file(s) were kept"),
        ("link", "hard link(s) to a file not copied were skipped"),
    ] {
        let paths: Vec<&str> = skipped.iter().filter(|k| k.1 == reason).map(|k| k.0.as_str()).collect();
        if !paths.is_empty() {
            eprintln!("qafas: {} {what}: {}", paths.len(), paths[..paths.len().min(3)].join(", "));
        }
    }
    Ok(())
}

type Skipped = (String, &'static str);

/// Compare names as case-insensitive file systems and HFS+ do.
fn git_name(s: &str) -> String {
    let ignorable = |c: &char| matches!(c, '\u{200c}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{206a}'..='\u{206f}' | '\u{feff}');
    s.chars().filter(|c| !ignorable(c)).collect::<String>().to_uppercase().to_lowercase()
}

// Git only reads this data; other `.git` files can make it run commands.
const GIT_DATA_FILES: [&str; 12] = [
    "head",
    "orig_head",
    "fetch_head",
    "merge_head",
    "cherry_pick_head",
    "revert_head",
    "index",
    "packed-refs",
    "shallow",
    "description",
    "commit_editmsg",
    "merge_msg",
];
const GIT_DATA_DIRS: [&str; 3] = ["objects", "refs", "logs"];

fn git_sensitive(path: &Path, kind: tar::EntryType) -> bool {
    let p: Vec<String> = path.components().map(|c| git_name(&c.as_os_str().to_string_lossy())).collect();
    let Some(at) = p.iter().position(|s| s == ".git") else { return false };
    // A `.git` file or link redirects the repository.
    if p.last().is_some_and(|s| s == ".git") {
        return !kind.is_dir();
    }
    let mut after: Vec<&str> = p[at + 1..].iter().map(String::as_str).collect();
    if kind.is_symlink() || after.contains(&".git") {
        return true;
    }
    while after.len() > 1 && matches!(after[0], "modules" | "worktrees") {
        after.drain(..2);
    }
    if kind.is_dir() {
        return after
            .first()
            .is_some_and(|d| !GIT_DATA_DIRS.contains(d) && !matches!(*d, "info" | "modules" | "worktrees"));
    }
    match after[..] {
        [file] => !GIT_DATA_FILES.contains(&file),
        ["info", "exclude" | "refs"] => false,
        [top, ..] => !GIT_DATA_DIRS.contains(&top),
        [] => false,
    }
}

struct Member<'a> {
    name: String,
    link: String,
    kind: tar::EntryType,
    mode: u32,
    mtime: u64,
    body: &'a [u8],
}

impl Member<'_> {
    fn parts(&self) -> Vec<&str> {
        self.name.split('/').filter(|p| !p.is_empty() && *p != ".").collect()
    }
}

fn same_on_disk(target: &Path, m: &Member) -> bool {
    let Ok(meta) = fs::symlink_metadata(target) else { return false };
    if m.kind.is_dir() {
        return meta.is_dir();
    }
    if m.kind.is_symlink() {
        return fs::read_link(target).is_ok_and(|l| l == Path::new(&m.link));
    }
    meta.is_file() && meta.len() == m.body.len() as u64 && fs::read(target).is_ok_and(|have| have == m.body)
}

/// Ignore case, so `.ENV` cannot replace `.env`.
fn upload_rules(dest: &Path) -> Vec<Rule> {
    let mut lines: Vec<String> = DEFAULT_IGNORE.iter().map(|s| s.to_string()).collect();
    if let Ok(b) = fs::read(dest.join(".sbxignore")) {
        lines.extend(String::from_utf8_lossy(&b).lines().map(str::to_owned));
    }
    lines.iter().filter_map(|l| compile(&l.to_lowercase())).collect()
}

fn local_only(root: &Path, m: &Member, rules: &[Rule]) -> bool {
    let parts = m.parts();
    for i in 1..=parts.len() {
        let Ok(meta) = fs::symlink_metadata(root.join(parts[..i].join("/"))) else { return false };
        let is_dir = i < parts.len() || m.kind.is_dir();
        if is_dir && meta.is_dir() {
            continue;
        }
        let excluded = (1..=i).any(|n| is_ignored(rules, &parts[..n].join("/").to_lowercase(), is_dir || n < i));
        if excluded {
            return true;
        }
    }
    false
}

/// Renames a new file, so the old content stays until the new one is complete.
fn replace(target: &Path, m: &Member, link_source: &Path, n: usize) -> std::io::Result<()> {
    let temp = target.with_file_name(format!(".sbx-pull-{}-{n}", std::process::id()));
    let written = (|| {
        if m.kind.is_symlink() {
            symlink(&m.link, &temp)?;
        } else if m.kind.is_hard_link() {
            fs::hard_link(link_source, &temp)?;
        } else {
            let mut file = fs::File::options().write(true).create_new(true).open(&temp)?;
            std::io::Write::write_all(&mut file, m.body)?;
            set_mode(&file, (m.mode & 0o755) | 0o600)?;
            file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(m.mtime))?;
        }
        if fs::symlink_metadata(target).is_ok_and(|meta| meta.is_dir()) {
            fs::remove_dir(target)?;
        }
        fs::rename(&temp, target)
    })();
    // A rename onto another name of the same file does nothing.
    let _ = fs::remove_file(&temp);
    written
}

#[cfg(unix)]
fn symlink(link: &str, at: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(link, at)
}

#[cfg(not(unix))]
fn symlink(_link: &str, _at: &Path) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[cfg(unix)]
fn set_mode(file: &fs::File, mode: u32) -> std::io::Result<()> {
    file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_file: &fs::File, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

fn unpack(data: &[u8], dest: &Path, allow_git_config: bool, overwrite_ignored: bool) -> Result<Vec<Skipped>> {
    check_tar(data)?;
    fs::create_dir_all(dest)?;
    let root = abspath(dest).canonicalize()?;
    let mut all = Vec::new();
    let mut ar = tar::Archive::new(data);
    for entry in ar.entries()? {
        let entry = entry?;
        let (start, size) = (entry.raw_file_position() as usize, entry.size() as usize);
        all.push(Member {
            name: entry.path()?.to_string_lossy().into_owned(),
            link: entry.link_name()?.map(|l| l.to_string_lossy().into_owned()).unwrap_or_default(),
            kind: entry.header().entry_type(),
            mode: entry.header().mode()?,
            mtime: entry.header().mtime()?,
            body: data.get(start..start + size).ok_or_else(|| refuse("truncated member"))?,
        });
    }
    let (chosen, mut skipped) = plan(&all, &root, allow_git_config, overwrite_ignored)?;
    let mut wrote = HashSet::new();
    for (n, (i, body_of)) in chosen.into_iter().enumerate() {
        let m = Member { body: all[body_of].body, name: all[i].name.clone(), link: all[i].link.clone(), ..all[i] };
        let name = Path::new(&m.name);
        check_on_disk(&root, name, m.kind.is_dir())?;
        let target = root.join(m.parts().join("/"));
        if m.kind.is_dir() {
            fs::create_dir_all(&target)?;
            continue;
        }
        let link: Vec<&str> = m.link.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
        let link = link.join("/");
        if m.kind.is_hard_link() && !wrote.contains(&link) {
            skipped.push((m.name.clone(), "link"));
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        replace(&target, &m, &root.join(&link), n)?;
        wrote.insert(m.parts().join("/"));
    }
    Ok(skipped)
}

fn outside(name: &Path) -> Error {
    Error::Invalid(format!("refusing to extract tar member outside destination: {}", name.display()))
}

fn refuse(why: &str) -> Error {
    Error::Invalid(format!("refusing to extract tar: {why}"))
}

fn tar_octal(field: &[u8], what: &str) -> Result<u64> {
    if field[0] & 0x80 != 0 {
        return Err(refuse(&format!("base-256 {what} field not supported")));
    }
    let pad = |b: &u8| *b == 0 || *b == b' ';
    let start = field.iter().position(|b| !pad(b)).unwrap_or(field.len());
    let end = field.iter().rposition(|b| !pad(b)).map_or(start, |i| i + 1);
    field[start..end].iter().try_fold(0u64, |n, b| match b {
        b'0'..=b'7' => Ok(n * 8 + u64::from(b - b'0')),
        _ => Err(refuse(&format!("{what} field is not octal"))),
    })
}

fn pax_size(mut records: &[u8]) -> Result<Option<u64>> {
    let mut size = None;
    while !records.is_empty() {
        let space = records.iter().position(|b| *b == b' ').ok_or_else(|| refuse("malformed PAX record"))?;
        let end = std::str::from_utf8(&records[..space]).ok().and_then(|s| s.parse::<usize>().ok());
        let end = end.filter(|e| *e > space + 1 && *e <= records.len() && records[e - 1] == b'\n');
        let end = end.ok_or_else(|| refuse("malformed PAX record"))?;
        let record = &records[space + 1..end - 1];
        if record.starts_with(b"GNU.sparse") {
            return Err(refuse("GNU sparse member"));
        }
        if let Some(value) = record.strip_prefix(b"size=") {
            let value = std::str::from_utf8(value).ok().and_then(|s| s.parse().ok());
            size = Some(value.ok_or_else(|| refuse("size field is not decimal"))?);
        }
        records = &records[end..];
    }
    Ok(size)
}

/// Refuses what a tar library accepts or ignores; all SDKs use the same rules.
fn check_tar(data: &[u8]) -> Result<()> {
    let mut pos = 0usize;
    let mut next: Option<u64> = None;
    loop {
        let h = data.get(pos..pos + 512).ok_or_else(|| refuse("truncated: no end-of-archive marker"))?;
        if h.iter().all(|b| *b == 0) {
            return match data.get(pos + 512..pos + 1024) {
                Some(next) if next.iter().all(|b| *b == 0) => Ok(()),
                _ => Err(refuse("truncated: incomplete end-of-archive marker")),
            };
        }
        let sum: u64 =
            h.iter().enumerate().map(|(i, b)| u64::from(if (148..156).contains(&i) { b' ' } else { *b })).sum();
        if sum != tar_octal(&h[148..156], "checksum")? {
            return Err(refuse("header checksum does not match"));
        }
        if !b"\x000125LKxg".contains(&h[156]) {
            return Err(refuse("special member type"));
        }
        let mut size = tar_octal(&h[124..136], "size")?;
        if !b"LKxg".contains(&h[156]) {
            size = next.take().unwrap_or(size);
        }
        if size != 0 && b"125".contains(&h[156]) {
            return Err(refuse("link or directory with data"));
        }
        if size > data.len() as u64 {
            return Err(refuse("truncated member"));
        }
        if matches!(h[156], b'x' | b'g') {
            let records = data.get(pos + 512..pos + 512 + size as usize).ok_or_else(|| refuse("truncated member"))?;
            let found = pax_size(records)?;
            if h[156] == b'x' {
                next = found;
            }
        }
        pos += 512 + (size as usize).div_ceil(512) * 512;
        if pos > data.len() {
            return Err(refuse("truncated member"));
        }
    }
}

fn tar_parts(name: &str) -> Vec<String> {
    name.split('/').filter(|p| !p.is_empty() && *p != ".").map(str::to_lowercase).collect()
}

/// Prevents writes through an existing symlink.
fn check_on_disk(dest_abs: &Path, name: &Path, is_dir: bool) -> Result<()> {
    let mut parts: Vec<_> = name.components().filter(|c| matches!(c, std::path::Component::Normal(_))).collect();
    if !is_dir {
        parts.pop();
    }
    let mut at = dest_abs.to_path_buf();
    for part in parts {
        at.push(part);
        if fs::symlink_metadata(&at).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(outside(name));
        }
    }
    Ok(())
}

fn leaves(key: &[String], target: &str, links: &HashSet<Vec<String>>) -> bool {
    if target.is_empty() || target.starts_with('/') {
        return true;
    }
    let mut stack = key[..key.len().saturating_sub(1)].to_vec();
    let mut crossed = false;
    for s in target.split('/') {
        match s {
            "" | "." => {}
            // After a symlink, `..` does not mean what the text says.
            ".." => {
                if crossed || stack.pop().is_none() {
                    return true;
                }
            }
            _ => {
                stack.push(s.to_lowercase());
                crossed = crossed || links.contains(&stack);
            }
        }
    }
    false
}

type Plan = (Vec<(usize, usize)>, Vec<Skipped>);

/// Returns what to write, as (member, content source), and what to skip.
fn plan(all: &[Member], root: &Path, allow_git_config: bool, overwrite_ignored: bool) -> Result<Plan> {
    let links: HashSet<Vec<String>> = all.iter().filter(|m| m.kind.is_symlink()).map(|m| tar_parts(&m.name)).collect();
    let out: HashSet<Vec<String>> = all
        .iter()
        .filter(|m| m.kind.is_symlink() && leaves(&tar_parts(&m.name), &m.link, &links))
        .map(|m| tar_parts(&m.name))
        .collect();
    let under = |set: &HashSet<Vec<String>>, key: &[String]| (1..key.len()).any(|i| set.contains(&key[..i]));
    let rules = upload_rules(root);
    let (mut files, mut gone) = (HashMap::new(), HashSet::new());
    let (mut chosen, mut skipped) = (Vec::new(), Vec::new());
    for (i, m) in all.iter().enumerate() {
        let Member { name, link, kind, .. } = m;
        let refused = || outside(Path::new(name));
        let key = tar_parts(name);
        if name.starts_with('/') || key.iter().any(|p| p == "..") {
            return Err(refused());
        }
        let mut body_of = i;
        let mut drop = under(&out, &key);
        if !drop {
            if under(&links, &key) || (!kind.is_symlink() && links.contains(&key)) {
                return Err(refused());
            }
            drop = out.contains(&key);
            if kind.is_hard_link() {
                let target = tar_parts(link);
                if link.starts_with('/') || target.iter().any(|p| p == "..") || gone.contains(&target) {
                    drop = true;
                } else {
                    body_of = *files.get(&target).ok_or_else(refused)?;
                }
            }
        }
        if drop {
            gone.insert(key);
            skipped.push((name.clone(), "outside"));
            continue;
        }
        if kind.is_file() || kind.is_hard_link() {
            files.insert(key, body_of);
        } else {
            files.remove(&key);
        }
        let parts = m.parts();
        if parts.is_empty() {
            continue;
        }
        let target = root.join(parts.join("/"));
        let content = Member { body: all[body_of].body, name: name.clone(), link: link.clone(), ..*m };
        if !allow_git_config && git_sensitive(&root.join(parts.join("/")), *kind) {
            if !kind.is_dir() && !same_on_disk(&target, &content) {
                skipped.push((name.clone(), "git"));
            }
        } else if !overwrite_ignored && local_only(root, m, &rules) {
            if !same_on_disk(&target, &content) {
                skipped.push((name.clone(), "local"));
            }
        } else {
            check_on_disk(root, Path::new(name), kind.is_dir())?;
            chosen.push((i, body_of));
        }
    }
    Ok((chosen, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "qafas-sdk-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn write(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }

    fn members(tar_bytes: &[u8]) -> Vec<String> {
        let mut ar = tar::Archive::new(tar_bytes);
        let mut v: Vec<String> =
            ar.entries().unwrap().map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    }

    #[test]
    fn default_ignore_has_the_same_24_entries_as_python_and_typescript() {
        assert_eq!(DEFAULT_IGNORE.len(), 24);
        assert_eq!(DEFAULT_IGNORE[0], "node_modules");
        assert_eq!(DEFAULT_IGNORE[12], "!.env.example");
        assert_eq!(DEFAULT_IGNORE[23], "secrets*");
    }

    #[test]
    fn default_ignore_excludes_secrets_and_build_output() {
        let root = tmp("pack1");
        write(&root, "src/main.py", "x");
        write(&root, ".git/config", "x");
        write(&root, ".env", "OPENAI_API_KEY=sk-live");
        write(&root, ".env.example", "OPENAI_API_KEY=");
        write(&root, "node_modules/left-pad/index.js", "x");
        write(&root, "dist/bundle.js", "x");
        write(&root, "deploy/server.key", "x");
        write(&root, ".ssh/id_rsa", "x");
        write(&root, "credentials.json", "x");
        write(&root, "debug.log", "x");
        assert_eq!(members(&pack_workspace(&root, &[]).unwrap()), [".env.example", ".git/config", "src/main.py"]);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn sbxignore_supports_anchored_dir_only_and_negated_rules() {
        let root = tmp("pack2");
        write(&root, "src/main.py", "x");
        write(&root, "secrets/db.json", "x"); // dir-only rule "secrets/" excludes the whole tree
        write(&root, "notes/keep.txt", "x"); // negated "!keep.txt" survives a broader exclude
        write(&root, "notes/draft.txt", "x");
        write(&root, "vendor/notes/draft.txt", "x"); // anchored "notes/draft.txt" must NOT match this nested copy
        write(&root, ".sbxignore", "secrets/\nnotes/draft.txt\n!keep.txt\n");
        assert_eq!(
            members(&pack_workspace(&root, &[]).unwrap()),
            [".sbxignore", "notes/keep.txt", "src/main.py", "vendor/notes/draft.txt"]
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn extra_ignore_comments_blank_lines_and_wildcards() {
        let root = tmp("pack3");
        write(&root, "a.tmp", "x");
        write(&root, "dir/b.tmp", "x");
        write(&root, "dir/c.txt", "x");
        write(&root, "dir/sub/d1.dat", "x");
        write(&root, "dir/sub/dd.dat", "x");
        let tar = pack_workspace(&root, &["# comment", "", "  ", "*.tmp", "/dir/sub/d?.dat", "!a.tmp"]).unwrap();
        // `*` and `?` never cross a `/`; the leading `/` anchors; `!a.tmp` re-includes (last match wins).
        assert_eq!(members(&tar), ["a.tmp", "dir/c.txt"]);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn symlinks_travel_as_links_and_are_not_followed() {
        let root = tmp("pack4");
        fs::create_dir_all(root.join("real")).unwrap();
        write(&root, "real/f.txt", "x");
        symlink("real", root.join("linkdir")).unwrap();
        symlink("real/f.txt", root.join("linkfile")).unwrap();
        symlink("/etc/passwd", root.join("outside")).unwrap();
        let data = pack_workspace(&root, &[]).unwrap();
        let mut ar = tar::Archive::new(&data[..]);
        let mut got = std::collections::BTreeMap::new();
        for e in ar.entries().unwrap() {
            let e = e.unwrap();
            let link = e.link_name().unwrap().map(|l| l.to_string_lossy().into_owned());
            got.insert(e.path().unwrap().to_string_lossy().into_owned(), (e.header().entry_type().is_symlink(), link));
        }
        assert_eq!(got["linkdir"], (true, Some("real".into())));
        assert!(got["linkfile"].0);
        assert_eq!(got["outside"], (true, Some("/etc/passwd".into())));
        assert!(!got.contains_key("linkdir/f.txt"), "a symlinked directory is not descended into");
        assert!(got.contains_key("real/f.txt"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn pack_then_unpack_round_trips_content_and_mode() {
        let root = tmp("pack5");
        write(&root, "sub/run.sh", "#!/bin/sh\n");
        fs::set_permissions(root.join("sub/run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        symlink("run.sh", root.join("sub/link")).unwrap();
        let dest = tmp("pack5-out").join("nested/out");
        unpack_tar(&pack_workspace(&root, &[]).unwrap(), &dest).unwrap();
        assert_eq!(fs::read_to_string(dest.join("sub/run.sh")).unwrap(), "#!/bin/sh\n");
        assert_eq!(fs::metadata(dest.join("sub/run.sh")).unwrap().permissions().mode() & 0o111, 0o111);
        assert_eq!(fs::read_link(dest.join("sub/link")).unwrap(), PathBuf::from("run.sh"));
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(dest.parent().unwrap().parent().unwrap()).unwrap();
    }

    /// A tar with a raw header, because `tar::Builder` refuses to write `..` / absolute names.
    fn raw_tar(name: &str, kind: u8, link: &str) -> Vec<u8> {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..107].copy_from_slice(b"0000644");
        h[108..115].copy_from_slice(b"0000000");
        h[116..123].copy_from_slice(b"0000000");
        h[124..135].copy_from_slice(b"00000000000");
        h[136..147].copy_from_slice(b"00000000000");
        h[156] = kind;
        h[157..157 + link.len()].copy_from_slice(link.as_bytes());
        h[257..263].copy_from_slice(b"ustar\0");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|b| *b as u32).sum();
        h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        h[155] = b' ';
        let mut v = h.to_vec();
        v.extend([0u8; 1024]);
        v
    }

    #[test]
    fn unpack_refuses_members_and_links_that_escape_the_destination() {
        let base = tmp("unpack");
        let dest = base.join("dest");
        for (name, kind, link) in [("../x", b'0', ""), ("/tmp/qafas-sdk-abs", b'0', ""), ("a/../../y", b'0', "")] {
            let err = unpack_tar(&raw_tar(name, kind, link), &dest).unwrap_err();
            assert!(matches!(err, Error::Invalid(_)), "{name} {link}: {err}");
            assert!(err.to_string().starts_with("refusing to extract tar "), "{err}");
        }
        assert_eq!(
            unpack_tar(&raw_tar("../x", b'0', ""), &dest).unwrap_err().to_string(),
            "refusing to extract tar member outside destination: ../x"
        );
        assert!(!base.join("x").exists() && !Path::new("/tmp/qafas-sdk-abs").exists());
        for (name, kind, link) in [("l", b'2', "../../etc"), ("l", b'2', "/etc/passwd"), ("h", b'1', "../outside")] {
            unpack_tar(&raw_tar(name, kind, link), &dest).unwrap();
            assert!(dest.join(name).symlink_metadata().is_err(), "{name} {link}");
        }
        // A harmless relative symlink and "./" prefixes (what the guest's tar produces) are fine.
        unpack_tar(&raw_tar("./ok", b'2', "sub/target"), &dest).unwrap();
        assert!(dest.join("ok").symlink_metadata().is_ok());
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn lexical_helpers() {
        assert_eq!(lexclean(Path::new("/a/b/../c/./d")), PathBuf::from("/a/c/d"));
        assert_eq!(lexclean(Path::new("/../a")), PathBuf::from("/a"));
        assert_eq!(lexclean(Path::new("a/../../b")), PathBuf::from("../b"));
    }

    #[test]
    fn unpack_refuses_a_non_octal_size_and_a_write_through_a_symlink() {
        let base = tmp("unpack-bad");
        let cat = |parts: &[Vec<u8>]| {
            // Keep only the header blocks of each member.
            let mut v: Vec<u8> = parts.iter().flat_map(|p| p[..512].to_vec()).collect();
            v.extend([0u8; 1024]);
            v
        };
        let ok = raw_tar("ok.txt", b'0', "");
        let ok_empty = |name: &str| {
            let mut h = raw_tar(name, b'0', "")[..512].to_vec();
            h[124..136].copy_from_slice(b"00000000000\0");
            checksum(&mut h);
            h
        };
        let mut bad = ok_empty("a");
        bad[124..136].copy_from_slice(b"8          \0");
        checksum(&mut bad);
        let through = cat(&[ok_empty("ok.txt"), raw_tar("l", b'2', "sub"), ok_empty("l/x")]);
        for (data, want) in [
            (cat(&[ok_empty("ok.txt"), bad, raw_tar("l", b'2', "/etc")]), "not octal"),
            (through, "outside destination"),
            (ok[..512].to_vec(), "truncated"),
        ] {
            let dest = base.join(want.replace(' ', "-"));
            let err = unpack_tar(&data, &dest).unwrap_err().to_string();
            assert!(err.contains(want), "{err}");
            assert!(!dest.join("ok.txt").exists());
        }
        fs::remove_dir_all(base).unwrap();
    }

    fn checksum(header: &mut [u8]) {
        header[148..156].fill(b' ');
        let sum: u32 = header[..512].iter().map(|b| u32::from(*b)).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    }

    fn real_tree(root: &Path, modules: bool) {
        let mode =
            |rel: &str, mode: u32| fs::set_permissions(root.join(rel), fs::Permissions::from_mode(mode)).unwrap();
        write(root, &format!("deep/{}/{}/{}.txt", "d".repeat(60), "e".repeat(60), "f".repeat(120)), "long");
        write(root, "name with spaces \u{fc}n\u{ef}code.txt", "u");
        write(root, "run.sh", "#!/bin/sh\n");
        mode("run.sh", 0o755);
        symlink("run.sh", root.join("run-link")).unwrap();
        fs::create_dir_all(root.join("empty")).unwrap();
        if !modules {
            return;
        }
        write(root, "node_modules/pkg/bin/tool.js", "t");
        mode("node_modules/pkg/bin/tool.js", 0o755);
        fs::create_dir_all(root.join("node_modules/.bin")).unwrap();
        symlink("../pkg/bin/tool.js", root.join("node_modules/.bin/tool")).unwrap();
    }

    fn snapshot(root: &Path, dir: &Path, out: &mut std::collections::BTreeMap<PathBuf, String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            let what = if meta.file_type().is_symlink() {
                format!("link {}", fs::read_link(&path).unwrap().display())
            } else if meta.is_dir() {
                snapshot(root, &path, out);
                "dir".into()
            } else {
                format!("file {} {}", meta.permissions().mode() & 0o111 != 0, fs::read_to_string(&path).unwrap())
            };
            out.insert(path.strip_prefix(root).unwrap().to_path_buf(), what);
        }
    }

    #[test]
    fn round_trips_a_real_tree() {
        for (tag, formats) in [("gnu", &["gnu", "gnutar"][..]), ("pax", &["pax"][..]), ("sdk", &[][..])] {
            let (src, dest) = (tmp(&format!("tree-{tag}")), tmp(&format!("tree-{tag}-out")));
            real_tree(&src, !formats.is_empty());
            let data = if formats.is_empty() {
                Some(pack_workspace(&src, &[]).unwrap())
            } else {
                formats.iter().find_map(|f| {
                    let out = std::process::Command::new("tar")
                        .args([&format!("--format={f}"), "-cf", "-", "-C", src.to_str().unwrap(), "."])
                        .env("COPYFILE_DISABLE", "1")
                        .output()
                        .unwrap();
                    out.status.success().then_some(out.stdout)
                })
            };
            let Some(data) = data else {
                eprintln!("skipped {tag}: this tar cannot write it");
                continue;
            };
            let mut want = Default::default();
            snapshot(&src, &src, &mut want);
            for _ in 0..2 {
                unpack_tar(&data, &dest).unwrap();
                let mut got = Default::default();
                snapshot(&dest, &dest, &mut got);
                assert_eq!(got, want, "{tag}");
            }
            fs::remove_dir_all(src).unwrap();
            fs::remove_dir_all(dest).unwrap();
        }
    }

    #[test]
    fn links_that_leave_are_skipped_with_what_sits_under_them() {
        let dest = tmp("skip");
        let mut b = tar::Builder::new(Vec::new());
        for (name, kind, link) in [
            ("abs", tar::EntryType::Symlink, "/etc"),
            ("up", tar::EntryType::Symlink, "../.."),
            ("here", tar::EntryType::Symlink, "."),
            ("sneaky", tar::EntryType::Symlink, "here/.."),
            ("abs/passwd", tar::EntryType::Regular, ""),
            ("sneaky/x", tar::EntryType::Regular, ""),
            ("in", tar::EntryType::Symlink, "ok.txt"),
            ("ok.txt", tar::EntryType::Regular, ""),
        ] {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(kind);
            h.set_size(0);
            h.set_mode(0o644);
            if link.is_empty() {
                b.append_data(&mut h, name, std::io::empty()).unwrap();
            } else {
                b.append_link(&mut h, name, link).unwrap();
            }
        }
        let mut skipped: Vec<String> =
            unpack(&b.into_inner().unwrap(), &dest, false, false).unwrap().into_iter().map(|k| k.0).collect();
        skipped.sort();
        assert_eq!(skipped, ["abs", "abs/passwd", "sneaky", "sneaky/x", "up"]);
        assert_eq!(fs::read_dir(&dest).unwrap().count(), 3);
        fs::remove_dir_all(dest).unwrap();
    }

    #[test]
    fn git_hooks_and_config_are_not_written_but_objects_are() {
        let dest = tmp("git");
        let bad = [
            ".git/anything",
            ".git/rebase-merge/git-rebase-todo",
            ".git/sequencer/todo",
            ".git/worktrees/w/gitdir",
            ".git/config",
            ".git/hooks/pre-commit",
            ".git/info/attributes",
            ".git/modules/m/hooks/x",
            "a/.git",
            "sub/.GIT/Config",
        ];
        let good = [
            ".git/objects/ab/cd",
            ".git/refs/heads/main",
            ".git/index",
            ".git/info/exclude",
            ".git/modules/m/HEAD",
            "config",
        ];
        let mut b = tar::Builder::new(Vec::new());
        for name in bad.iter().chain(&good) {
            let mut h = tar::Header::new_gnu();
            h.set_size(1);
            h.set_mode(0o755);
            b.append_data(&mut h, name, &b"x"[..]).unwrap();
        }
        let data = b.into_inner().unwrap();
        write(&dest, ".git/hooks/pre-commit", "mine");
        let mut skipped = unpack(&data, &dest, false, false).unwrap();
        skipped.sort();
        let mut want = bad.map(|n| (n.to_string(), "git"));
        want.sort();
        assert_eq!(skipped, want);
        assert_eq!(fs::read_to_string(dest.join(".git/hooks/pre-commit")).unwrap(), "mine");
        assert!(!dest.join(".git/config").exists());
        assert!(good.iter().all(|n| dest.join(n).is_file()));
        unpack_tar_with(&data, &dest, true, false).unwrap();
        assert_eq!(fs::read_to_string(dest.join(".git/hooks/pre-commit")).unwrap(), "x");
        fs::remove_dir_all(dest).unwrap();
    }

    #[test]
    fn local_files_the_upload_leaves_out_are_kept_and_hard_links_bind_only_written_files() {
        let dest = tmp("local");
        let mut b = tar::Builder::new(Vec::new());
        for name in [".git/config", "build/new", "build/out", "app.js"] {
            let mut h = tar::Header::new_gnu();
            h.set_size(1);
            h.set_mode(0o644);
            b.append_data(&mut h, name, &b"x"[..]).unwrap();
        }
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Link);
        h.set_size(0);
        h.set_mode(0o644);
        b.append_link(&mut h, "hard", ".git/config").unwrap();
        let data = b.into_inner().unwrap();
        for name in [".git/config", "build/out", "app.js"] {
            write(&dest, name, "mine");
        }
        let mut skipped = unpack(&data, &dest, false, false).unwrap();
        skipped.sort();
        let want = [(".git/config", "git"), ("build/out", "local"), ("hard", "link")];
        assert_eq!(skipped, want.map(|(p, r)| (p.to_string(), r)));
        for (name, body) in [("build/out", "mine"), ("build/new", "x"), ("app.js", "x")] {
            assert_eq!(fs::read_to_string(dest.join(name)).unwrap(), body, "{name}");
        }
        assert!(dest.join("hard").symlink_metadata().is_err());
        unpack_tar_with(&data, &dest, false, true).unwrap();
        assert_eq!(fs::read_to_string(dest.join("build/out")).unwrap(), "x");
        fs::remove_dir_all(dest).unwrap();
    }
}
