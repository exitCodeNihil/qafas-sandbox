"""unpack_tar() against a hostile archive: nothing is written."""

import io
import os
import subprocess
import sys
import tarfile
import tempfile
import unicodedata
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from qafas_sandbox import pack_workspace, unpack_tar  # noqa: E402


def _tar(*members) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, kind, link in members:
            info = tarfile.TarInfo(name)
            info.type, info.linkname = kind, link
            info.size = 1 if kind == tarfile.REGTYPE else 0
            tar.addfile(info, io.BytesIO(b"x") if info.size else None)
    return buf.getvalue()


def _bad_size(data: bytes, at: int) -> bytes:
    header = bytearray(data[at:at + 512])
    header[124:136] = b"8          \0"
    header[148:156] = b" " * 8
    header[148:156] = b"%06o\0 " % sum(header)
    return data[:at] + bytes(header) + data[at + 512:]


class TestUnpackRefuses(unittest.TestCase):
    def test_hostile_archives(self):
        reg, sym = tarfile.REGTYPE, tarfile.SYMTYPE
        ok = ("ok.txt", reg, "")
        cases = {
            "non-octal size": _bad_size(_tar(ok, ("a", reg, ""), ("l", sym, "/etc")), 1024),
            "symlink then write through": _tar(ok, ("l", sym, "sub"), ("l/x", reg, "")),
            "no end marker": _tar(ok)[:1024],
            "fifo": _tar(ok, ("f", tarfile.FIFOTYPE, "")),
        }
        for label, data in cases.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as dest:
                with self.assertRaisesRegex(ValueError, "refusing to extract"):
                    unpack_tar(data, dest)
                self.assertEqual(os.listdir(dest), [])


def _real_tree(root: str, modules: bool) -> None:
    def write(rel, body, mode=0o644):
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(body)
        os.chmod(path, mode)

    write(f"deep/{'d' * 60}/{'e' * 60}/{'f' * 120}.txt", "long")
    write("name with spaces \u00fcn\u00efcode.txt", "u")
    write("run.sh", "#!/bin/sh\n", 0o755)
    os.mkdir(os.path.join(root, "empty"))
    os.symlink("run.sh", os.path.join(root, "run-link"))
    if not modules:
        return
    write("node_modules/pkg/bin/tool.js", "t", 0o755)
    os.makedirs(os.path.join(root, "node_modules/.bin"))
    os.symlink("../pkg/bin/tool.js", os.path.join(root, "node_modules/.bin/tool"))


def _snapshot(root: str) -> dict:
    out = {}
    for base, dirs, files in os.walk(root):
        for name in dirs + files:
            path = os.path.join(base, name)
            key = unicodedata.normalize("NFC", os.path.relpath(path, root))
            if os.path.islink(path):
                out[key] = ("link", os.readlink(path))
            elif os.path.isdir(path):
                out[key] = ("dir",)
            else:
                with open(path) as f:
                    out[key] = ("file", bool(os.stat(path).st_mode & 0o111), f.read())
    return out


class TestSkippedLinks(unittest.TestCase):
    def test_links_that_leave_are_skipped_with_what_sits_under_them(self):
        reg, sym = tarfile.REGTYPE, tarfile.SYMTYPE
        data = _tar(("abs", sym, "/etc"), ("up", sym, "../.."), ("here", sym, "."), ("sneaky", sym, "here/.."),
                    ("abs/passwd", reg, ""), ("sneaky/x", reg, ""), ("hard", tarfile.LNKTYPE, "../x"),
                    ("in", sym, "ok.txt"), ("ok.txt", reg, ""))
        with tempfile.TemporaryDirectory() as dest:
            with self.assertLogs("qafas_sandbox.client", "WARNING"):
                skipped = unpack_tar(data, dest)
            self.assertEqual(sorted(p for p, _ in skipped), ["abs", "abs/passwd", "hard", "sneaky", "sneaky/x", "up"])
            self.assertEqual(sorted(os.listdir(dest)), ["here", "in", "ok.txt"])


class TestGitConfig(unittest.TestCase):
    def test_hooks_and_config_are_not_written_but_objects_are(self):
        reg = tarfile.REGTYPE
        bad = [".git/hooks/pre-commit", ".git/config", ".git/modules/m/hooks/x", "sub/.GIT/Config", ".git/info/attributes", "a/.git",
               ".git/rebase-merge/git-rebase-todo", ".git/sequencer/todo", ".git/worktrees/w/gitdir", ".git/anything"]
        good = [".git/objects/ab/cd", ".git/refs/heads/main", ".git/index", ".git/info/exclude", ".git/modules/m/HEAD", "config"]
        data = _tar(*[(n, reg, "") for n in bad + good])
        with tempfile.TemporaryDirectory() as dest:
            os.makedirs(os.path.join(dest, ".git/hooks"))
            hook = os.path.join(dest, ".git/hooks/pre-commit")
            with open(hook, "w") as f:
                f.write("mine")
            with self.assertLogs("qafas_sandbox.client", "WARNING"):
                skipped = unpack_tar(data, dest)
            self.assertEqual(sorted(skipped), sorted((n, "git") for n in bad))
            with open(hook) as f:
                self.assertEqual(f.read(), "mine")
            self.assertFalse(os.path.exists(os.path.join(dest, ".git/config")))
            for name in good:
                self.assertTrue(os.path.isfile(os.path.join(dest, name)), name)
            self.assertEqual(unpack_tar(data, dest, allow_git_config=True), [])
            with open(hook) as f:
                self.assertEqual(f.read(), "x")


class TestKeepsLocalFiles(unittest.TestCase):
    def test_a_local_file_the_upload_leaves_out_is_kept(self):
        reg = tarfile.REGTYPE
        data = _tar(*[(n, reg, "") for n in (".ENV", "build/out", "build/new", "app.js")])
        with tempfile.TemporaryDirectory() as dest:
            os.mkdir(os.path.join(dest, "build"))
            for name in (".env", "build/out", "app.js"):
                with open(os.path.join(dest, name), "w") as f:
                    f.write("mine")
            with self.assertLogs("qafas_sandbox.client", "WARNING"):
                skipped = unpack_tar(data, dest)
            # On a case-sensitive file system `.ENV` is a new file.
            want = [("build/out", "local")]
            if os.path.exists(os.path.join(dest, ".Env")):
                want.insert(0, (".ENV", "local"))
            self.assertEqual(skipped, want)
            for name, body in ((".env", "mine"), ("build/out", "mine"), ("build/new", "x"), ("app.js", "x")):
                with open(os.path.join(dest, name)) as f:
                    self.assertEqual(f.read(), body, name)
            self.assertEqual(unpack_tar(data, dest, overwrite_ignored=True), [])
            with open(os.path.join(dest, "build/out")) as f:
                self.assertEqual(f.read(), "x")

    def test_a_hard_link_never_binds_a_file_that_was_not_written(self):
        data = _tar((".git/config", tarfile.REGTYPE, ""), ("x", tarfile.LNKTYPE, ".git/config"))
        with tempfile.TemporaryDirectory() as dest:
            os.mkdir(os.path.join(dest, ".git"))
            with open(os.path.join(dest, ".git/config"), "w") as f:
                f.write("secret")
            with self.assertLogs("qafas_sandbox.client", "WARNING"):
                skipped = unpack_tar(data, dest)
            self.assertEqual(skipped, [(".git/config", "git"), ("x", "link")])
            self.assertFalse(os.path.lexists(os.path.join(dest, "x")))


class TestRoundTrip(unittest.TestCase):
    def test_real_tree(self):
        for formats in (("gnu", "gnutar"), ("pax",), ()):
            with self.subTest(formats or "sdk"), tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dest:
                _real_tree(src, bool(formats))
                data = pack_workspace(src) if not formats else None
                for fmt in formats:
                    tar = subprocess.run(["tar", f"--format={fmt}", "-cf", "-", "-C", src, "."],
                                         capture_output=True, env={**os.environ, "COPYFILE_DISABLE": "1"})
                    if tar.returncode == 0:
                        data = tar.stdout
                        break
                if data is None:
                    self.skipTest(f"this tar cannot write {formats}")
                for _ in range(2):
                    unpack_tar(data, dest)
                    self.assertEqual(_snapshot(dest), _snapshot(src))


if __name__ == "__main__":
    unittest.main()
