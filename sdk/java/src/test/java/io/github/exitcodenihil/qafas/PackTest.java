package io.github.exitcodenihil.qafas;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.apache.commons.compress.archivers.tar.TarConstants;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Port of sdk/python/tests/test_pack.py plus the tar-unpack guards. */
class PackTest {
    private static void write(Path root, String rel, String body) throws IOException {
        Path p = root.resolve(rel);
        Files.createDirectories(p.getParent());
        Files.writeString(p, body);
    }

    private static Map<String, TarArchiveEntry> entries(byte[] tar) throws IOException {
        Map<String, TarArchiveEntry> m = new HashMap<>();
        try (TarArchiveInputStream in = new TarArchiveInputStream(new ByteArrayInputStream(tar))) {
            for (TarArchiveEntry e; (e = in.getNextEntry()) != null; ) m.put(e.getName(), e);
        }
        return m;
    }

    private static List<String> names(byte[] tar) throws IOException {
        List<String> l = new ArrayList<>(entries(tar).keySet());
        Collections.sort(l);
        return l;
    }

    @Test
    void defaultIgnoreIsThePythonList() {
        assertEquals(24, Pack.DEFAULT_IGNORE.size());
        assertEquals("node_modules", Pack.DEFAULT_IGNORE.get(0));
        assertEquals("!.env.example", Pack.DEFAULT_IGNORE.get(12));
        assertEquals("secrets*", Pack.DEFAULT_IGNORE.get(23));
    }

    @Test
    void defaultIgnoreExcludesSecretsAndBuildOutput(@TempDir Path root) throws IOException {
        write(root, "src/main.py", "x");
        write(root, ".git/config", "x");
        write(root, ".env", "OPENAI_API_KEY=sk-live");
        write(root, ".env.example", "OPENAI_API_KEY=");
        write(root, "node_modules/left-pad/index.js", "x");
        write(root, "dist/bundle.js", "x");
        write(root, "deploy/server.key", "x");
        write(root, ".ssh/id_rsa", "x");
        write(root, "credentials.json", "x");
        write(root, "debug.log", "x");

        assertEquals(List.of(".env.example", ".git/config", "src/main.py"), names(Pack.packWorkspace(root)));
    }

    @Test
    void sbxignoreSupportsAnchoredDirOnlyAndNegatedRules(@TempDir Path root) throws IOException {
        write(root, "src/main.py", "x");
        write(root, "secrets/db.json", "x"); // dir-only rule "secrets/" excludes the whole tree
        write(root, "notes/keep.txt", "x"); // negated "!keep.txt" survives a broader exclude
        write(root, "notes/draft.txt", "x");
        write(root, "vendor/notes/draft.txt", "x"); // anchored "notes/draft.txt" must NOT match this nested copy
        write(root, ".sbxignore", "secrets/\nnotes/draft.txt\n!keep.txt\n");

        assertEquals(List.of(".sbxignore", "notes/keep.txt", "src/main.py", "vendor/notes/draft.txt"),
                names(Pack.packWorkspace(root)));
    }

    @Test
    void extraIgnoreAndGlobsAndLastRuleWins(@TempDir Path root) throws IOException {
        write(root, "a.txt", "x");
        write(root, "b.tmp", "x");
        write(root, "c1.dat", "x");
        write(root, "cc.dat", "x");
        write(root, ".sbxignore", "# comment\n\n*.tmp\n");
        // "?" matches one non-slash char; the later "!a.txt" wins over the earlier "a.*".
        assertEquals(List.of(".sbxignore", "a.txt", "cc.dat"),
                names(Pack.packWorkspace(root, List.of("a.*", "!a.txt", "c?.dat", "!cc.dat"))));
    }

    @Test
    void symlinksTravelAsLinksAndAreNotFollowed(@TempDir Path d) throws IOException {
        Files.createDirectories(d.resolve("real"));
        Files.writeString(d.resolve("real/f.txt"), "x");
        Files.createSymbolicLink(d.resolve("linkdir"), Path.of("real"));
        Files.createSymbolicLink(d.resolve("linkfile"), Path.of("real/f.txt"));
        Files.createSymbolicLink(d.resolve("outside"), Path.of("/etc/passwd"));

        Map<String, TarArchiveEntry> m = entries(Pack.packWorkspace(d));
        assertTrue(m.get("linkdir").isSymbolicLink());
        assertEquals("real", m.get("linkdir").getLinkName());
        assertTrue(m.get("linkfile").isSymbolicLink());
        assertTrue(m.get("outside").isSymbolicLink());
        assertEquals("/etc/passwd", m.get("outside").getLinkName());
        assertFalse(m.containsKey("linkdir/f.txt"), "a symlinked directory is not descended into");
        assertTrue(m.containsKey("real/f.txt"));
    }

    @Test
    void roundTripKeepsContentModeAndLinks(@TempDir Path src, @TempDir Path dst) throws IOException {
        write(src, "bin/run.sh", "#!/bin/sh\n");
        Files.setPosixFilePermissions(src.resolve("bin/run.sh"), java.nio.file.attribute.PosixFilePermissions.fromString("rwxr-xr-x"));
        write(src, "sub/n.txt", "nested");
        Files.createSymbolicLink(src.resolve("l"), Path.of("sub/n.txt"));

        Pack.unpackTar(Pack.packWorkspace(src), dst.resolve("out"));
        assertEquals("nested", Files.readString(dst.resolve("out/sub/n.txt")));
        assertTrue(Files.isExecutable(dst.resolve("out/bin/run.sh")));
        assertEquals(Path.of("sub/n.txt"), Files.readSymbolicLink(dst.resolve("out/l")));
    }

    private static byte[] tarWith(String name, byte linkType, String linkName) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (TarArchiveOutputStream t = new TarArchiveOutputStream(buf)) {
            TarArchiveEntry e = new TarArchiveEntry(name, linkType, true);
            if (linkType == TarConstants.LF_SYMLINK) {
                e.setLinkName(linkName);
            } else {
                byte[] data = "pwned".getBytes(StandardCharsets.UTF_8);
                e.setSize(data.length);
                t.putArchiveEntry(e);
                t.write(data);
                t.closeArchiveEntry();
                t.finish();
                return buf.toByteArray();
            }
            t.putArchiveEntry(e);
            t.closeArchiveEntry();
            t.finish();
        }
        return buf.toByteArray();
    }

    @Test
    void unpackRefusesMembersOutsideDestination(@TempDir Path base) throws IOException {
        Path dest = base.resolve("dest");
        IOException e = assertThrows(IOException.class,
                () -> Pack.unpackTar(tarWith("../x", TarConstants.LF_NORMAL, null), dest));
        assertEquals("refusing to extract tar member outside destination: ../x", e.getMessage());
        assertFalse(Files.exists(base.resolve("x")));

        Path abs = base.resolve("abs-target");
        e = assertThrows(IOException.class,
                () -> Pack.unpackTar(tarWith(abs.toString(), TarConstants.LF_NORMAL, null), dest));
        assertTrue(e.getMessage().startsWith("refusing to extract tar member outside destination: "));
        assertFalse(Files.exists(abs));
    }

    @Test
    void unpackSkipsSymlinksThatEscape(@TempDir Path base) throws IOException {
        Path dest = base.resolve("dest");
        assertEquals(java.util.List.of(new Pack.Skipped("l", "outside")), Pack.unpack(tarWith("l", TarConstants.LF_SYMLINK, "../outside"), dest, false, false));
        assertEquals(java.util.List.of(new Pack.Skipped("l", "outside")), Pack.unpack(tarWith("l", TarConstants.LF_SYMLINK, "/etc/passwd"), dest, false, false));
        assertFalse(Files.exists(dest.resolve("l"), java.nio.file.LinkOption.NOFOLLOW_LINKS));
    }

    private static void realTree(Path root, boolean modules) throws IOException {
        String deep = "deep/" + "d".repeat(60) + "/" + "e".repeat(60);
        Files.createDirectories(root.resolve(deep));
        Files.writeString(root.resolve(deep + "/" + "f".repeat(120) + ".txt"), "long");
        Files.writeString(root.resolve("name with spaces \u00fcn\u00efcode.txt"), "u");
        Files.writeString(root.resolve("run.sh"), "#!/bin/sh\n");
        root.resolve("run.sh").toFile().setExecutable(true, false);
        Files.createSymbolicLink(root.resolve("run-link"), Path.of("run.sh"));
        Files.createDirectories(root.resolve("empty"));
        if (!modules) return;
        Files.createDirectories(root.resolve("node_modules/pkg/bin"));
        Files.createDirectories(root.resolve("node_modules/.bin"));
        Files.writeString(root.resolve("node_modules/pkg/bin/tool.js"), "t");
        root.resolve("node_modules/pkg/bin/tool.js").toFile().setExecutable(true, false);
        Files.createSymbolicLink(root.resolve("node_modules/.bin/tool"), Path.of("../pkg/bin/tool.js"));
    }

    private static java.util.Map<String, String> snapshot(Path root) throws IOException {
        java.util.Map<String, String> out = new java.util.TreeMap<>();
        try (java.util.stream.Stream<Path> paths = Files.walk(root)) {
            for (Path p : paths.filter(x -> !x.equals(root)).toList()) {
                String what;
                if (Files.isSymbolicLink(p)) what = "link " + Files.readSymbolicLink(p);
                else if (Files.isDirectory(p)) what = "dir";
                else what = "file " + Files.isExecutable(p) + " " + Files.readString(p);
                out.put(root.relativize(p).toString(), what);
            }
        }
        return out;
    }

    @Test
    void roundTripsARealTree(@TempDir Path base) throws IOException, InterruptedException {
        String[][] variants = {{"gnu", "gnutar"}, {"pax"}, {}};
        for (int v = 0; v < variants.length; v++) {
            Path src = Files.createDirectories(base.resolve("src" + v));
            Path dest = base.resolve("out" + v);
            realTree(src, variants[v].length > 0);
            byte[] data = variants[v].length == 0 ? Pack.packWorkspace(src) : null;
            for (String format : variants[v]) {
                ProcessBuilder tar = new ProcessBuilder("tar", "--format=" + format, "-cf", "-", "-C", src.toString(), ".");
                tar.environment().put("COPYFILE_DISABLE", "1");
                tar.redirectError(ProcessBuilder.Redirect.DISCARD);
                Process p = tar.start();
                byte[] out = p.getInputStream().readAllBytes();
                if (p.waitFor() == 0) {
                    data = out;
                    break;
                }
            }
            if (data == null) continue;
            for (int pass = 0; pass < 2; pass++) {
                Pack.unpackTar(data, dest);
                assertEquals(snapshot(src), snapshot(dest));
            }
        }
    }

    @Test
    void gitHooksAndConfigAreNotWrittenButObjectsAre(@TempDir Path dest) throws IOException {
        java.util.List<String> bad = java.util.List.of(".git/config", ".git/hooks/pre-commit", ".git/info/attributes", "sub/.GIT/Config",
                ".git/rebase-merge/git-rebase-todo", ".git/sequencer/todo", ".git/anything");
        java.util.List<String> good = java.util.List.of(".git/objects/ab/cd", ".git/index", ".git/info/exclude", "config");
        java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
        try (org.apache.commons.compress.archivers.tar.TarArchiveOutputStream tar =
                new org.apache.commons.compress.archivers.tar.TarArchiveOutputStream(buf)) {
            for (String name : java.util.stream.Stream.concat(bad.stream(), good.stream()).toList()) {
                tar.putArchiveEntry(new org.apache.commons.compress.archivers.tar.TarArchiveEntry(name));
                tar.closeArchiveEntry();
            }
        }
        Files.createDirectories(dest.resolve(".git/hooks"));
        Files.writeString(dest.resolve(".git/hooks/pre-commit"), "mine");
        java.util.List<Pack.Skipped> skipped = Pack.unpack(buf.toByteArray(), dest, false, false);
        assertEquals(bad, skipped.stream().map(Pack.Skipped::path).toList());
        assertEquals("mine", Files.readString(dest.resolve(".git/hooks/pre-commit")));
        assertFalse(Files.exists(dest.resolve(".git/config")));
        for (String name : good) assertTrue(Files.isRegularFile(dest.resolve(name)), name);
        Pack.unpackTar(buf.toByteArray(), dest, true);
        assertEquals("", Files.readString(dest.resolve(".git/hooks/pre-commit")));
    }

    @Test
    void localFilesTheUploadLeavesOutAreKeptAndHardLinksBindOnlyWrittenFiles(@TempDir Path dest) throws IOException {
        java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
        try (org.apache.commons.compress.archivers.tar.TarArchiveOutputStream tar =
                new org.apache.commons.compress.archivers.tar.TarArchiveOutputStream(buf)) {
            for (String name : new String[] {".git/config", "build/new", "build/out", "app.js"}) {
                tar.putArchiveEntry(new org.apache.commons.compress.archivers.tar.TarArchiveEntry(name));
                tar.closeArchiveEntry();
            }
            org.apache.commons.compress.archivers.tar.TarArchiveEntry hard =
                    new org.apache.commons.compress.archivers.tar.TarArchiveEntry("hard", TarConstants.LF_LINK);
            hard.setLinkName(".git/config");
            tar.putArchiveEntry(hard);
            tar.closeArchiveEntry();
        }
        for (String name : new String[] {".git/config", "build/out", "app.js"}) {
            Files.createDirectories(dest.resolve(name).getParent());
            Files.writeString(dest.resolve(name), "mine");
        }
        java.util.List<Pack.Skipped> skipped = Pack.unpack(buf.toByteArray(), dest, false, false);
        assertEquals(java.util.List.of(new Pack.Skipped(".git/config", "git"), new Pack.Skipped("build/out", "local"),
                new Pack.Skipped("hard", "link")), skipped);
        assertEquals("mine", Files.readString(dest.resolve("build/out")));
        assertEquals("", Files.readString(dest.resolve("app.js")));
        assertFalse(Files.exists(dest.resolve("hard")));
        Pack.unpackTar(buf.toByteArray(), dest, false, true);
        assertEquals("", Files.readString(dest.resolve("build/out")));
    }
}
