package io.github.exitcodenihil.qafas;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.apache.commons.compress.archivers.tar.TarConstants;

/**
 * Workspace tar packing and unpacking, with the same ignore engine as the Python and TypeScript SDKs
 * (sdk/ts/src/pack.ts), so all packers exclude the same files. The one thing this must never do is upload
 * a credential.
 */
public final class Pack {
    private Pack() {}

    /** What never leaves the machine. Same entries, same order as the Python and TypeScript SDKs. */
    public static final List<String> DEFAULT_IGNORE = List.of(
            "node_modules", ".venv", "venv", "__pycache__", "target", "dist", "build", ".next", ".cache",
            "*.log", ".env", ".env.*", "!.env.example", "*.pem", "*.key", "id_rsa*", ".aws", ".ssh", ".gnupg",
            ".netrc", ".npmrc", ".pypirc", "credentials*", "secrets*");

    private record Rule(Pattern re, boolean dirOnly, boolean anchored, boolean negate) {}

    /** {@code #} comments, {@code !} re-includes, trailing {@code /} = directories only, a {@code /} anywhere anchors to the root. */
    static Rule compile(String line) {
        String p = line.strip();
        if (p.isEmpty() || p.startsWith("#")) return null;
        boolean negate = p.startsWith("!");
        if (negate) p = p.substring(1);
        boolean dirOnly = p.endsWith("/");
        if (dirOnly) p = p.substring(0, p.length() - 1);
        boolean anchored = p.contains("/");
        if (p.startsWith("/")) p = p.substring(1);
        if (p.isEmpty()) return null;
        StringBuilder re = new StringBuilder();
        for (char c : p.toCharArray()) {
            re.append(c == '*' ? "[^/]*" : c == '?' ? "[^/]" : Pattern.quote(String.valueOf(c)));
        }
        return new Rule(Pattern.compile(re.toString()), dirOnly, anchored, negate);
    }

    /** Last matching rule wins, so {@code !.env.example} survives {@code .env.*}. */
    private static boolean ignored(List<Rule> rules, String rel, boolean isDir) {
        String name = rel.substring(rel.lastIndexOf('/') + 1);
        boolean ignored = false;
        for (Rule r : rules) {
            if (r.dirOnly() && !isDir) continue;
            if (r.re().matcher(r.anchored() ? rel : name).matches()) ignored = !r.negate();
        }
        return ignored;
    }

    public static byte[] packWorkspace(Path cwd) throws IOException {
        return packWorkspace(cwd, List.of());
    }

    /**
     * Tar of {@code cwd}: relative {@code /}-separated names, files and symlinks only (links are stored as
     * links, never followed; directories are implied by their files), honouring {@link #DEFAULT_IGNORE}, the
     * lines of {@code <cwd>/.sbxignore}, then {@code extraIgnore}. Buffered in memory.
     */
    // ponytail: whole tar in a byte[] (Python does too); stream into a PipedInputStream body if huge workspaces matter
    public static byte[] packWorkspace(Path cwd, List<String> extraIgnore) throws IOException {
        List<String> lines = new ArrayList<>(DEFAULT_IGNORE);
        Path sbxignore = cwd.resolve(".sbxignore");
        if (Files.isRegularFile(sbxignore)) lines.addAll(Files.readAllLines(sbxignore));
        lines.addAll(extraIgnore);
        List<Rule> rules = new ArrayList<>();
        for (String l : lines) {
            Rule r = compile(l);
            if (r != null) rules.add(r);
        }
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (TarArchiveOutputStream tar = new TarArchiveOutputStream(buf)) {
            tar.setLongFileMode(TarArchiveOutputStream.LONGFILE_POSIX);
            tar.setBigNumberMode(TarArchiveOutputStream.BIGNUMBER_POSIX);
            walk(cwd, "", rules, tar);
            tar.finish();
        }
        return buf.toByteArray();
    }

    private static void walk(Path dir, String relDir, List<Rule> rules, TarArchiveOutputStream tar) throws IOException {
        List<Path> entries;
        try (Stream<Path> s = Files.list(dir)) {
            entries = s.sorted(Comparator.comparing(p -> p.getFileName().toString())).toList();
        }
        List<Path> subdirs = new ArrayList<>();
        List<Path> files = new ArrayList<>();
        if (!relDir.isEmpty() && entries.isEmpty()) {
            tar.putArchiveEntry(new TarArchiveEntry(dir, relDir));
            tar.closeArchiveEntry();
        }
        for (Path p : entries) {
            boolean symlink = Files.isSymbolicLink(p);
            // os.walk semantics: a symlink to a directory is listed among the directories.
            if (symlink && Files.isDirectory(p)) {
                if (!ignored(rules, relDir + p.getFileName(), true)) addEntry(tar, p, relDir + p.getFileName());
            } else if (!symlink && Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) {
                if (!ignored(rules, relDir + p.getFileName(), true)) subdirs.add(p);
            } else {
                files.add(p);
            }
        }
        for (Path p : files) {
            String rel = relDir + p.getFileName();
            if (!ignored(rules, rel, false)) addEntry(tar, p, rel);
        }
        for (Path p : subdirs) walk(p, relDir + p.getFileName() + "/", rules, tar);
    }

    private static void addEntry(TarArchiveOutputStream tar, Path p, String name) throws IOException {
        if (Files.isSymbolicLink(p)) {
            TarArchiveEntry e = new TarArchiveEntry(name, TarConstants.LF_SYMLINK);
            e.setLinkName(Files.readSymbolicLink(p).toString());
            e.setModTime(Files.getLastModifiedTime(p, LinkOption.NOFOLLOW_LINKS));
            tar.putArchiveEntry(e);
            tar.closeArchiveEntry();
        } else if (Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
            TarArchiveEntry e = new TarArchiveEntry(p, name);
            e.setMode(mode(p));
            tar.putArchiveEntry(e);
            Files.copy(p, tar);
            tar.closeArchiveEntry();
        } // sockets, fifos and devices are skipped, like tarfile does
    }

    /** rwx bits as in {@code st_mode & 0777}; 0644 where the file system has no POSIX permissions. */
    private static int mode(Path p) throws IOException {
        try {
            int mode = 0;
            for (PosixFilePermission perm : Files.getPosixFilePermissions(p, LinkOption.NOFOLLOW_LINKS)) {
                mode |= 0400 >> perm.ordinal();
            }
            return mode;
        } catch (UnsupportedOperationException e) {
            return 0644;
        }
    }

    /**
     * Extracts a tar (as produced by {@link #packWorkspace} or {@code download_tar}) into {@code dest}, refusing
     * any member, or symlink target, that would land outside it (the tar comes from a host we do not fully trust).
     */
    public static void unpackTar(byte[] data, Path dest) throws IOException {
        unpackTar(data, dest, false);
    }

    /** {@code allowGitConfig} writes git hooks and config, which git runs on this machine. */
    public static void unpackTar(byte[] data, Path dest, boolean allowGitConfig) throws IOException {
        List<Skipped> skipped = unpack(data, dest, allowGitConfig);
        for (String[] r : new String[][] {{"outside", "link(s) that point outside the folder"}, {"git", "git hook or config file(s)"}}) {
            List<String> paths = skipped.stream().filter(k -> k.reason().equals(r[0])).map(Skipped::path).toList();
            if (!paths.isEmpty()) {
                System.getLogger(Pack.class.getName()).log(System.Logger.Level.WARNING,
                        paths.size() + " " + r[1] + " were not copied: " + String.join(", ", paths.subList(0, Math.min(3, paths.size()))));
            }
        }
    }

    record Skipped(String path, String reason) {}

    static List<Skipped> unpack(byte[] data, Path dest, boolean allowGitConfig) throws IOException {
        checkTar(data);
        Files.createDirectories(dest);
        Path root = dest.toAbsolutePath().normalize();
        Path real = root.toRealPath();
        java.util.Map<Integer, Skipped> skip = checkMembers(data, root, allowGitConfig ? null : real);
        List<Skipped> skipped = new ArrayList<>();
        try (TarArchiveInputStream tar = new TarArchiveInputStream(new ByteArrayInputStream(data))) {
            TarArchiveEntry e;
            for (int i = 0; (e = tar.getNextEntry()) != null; i++) {
                Skipped left = skip.get(i);
                if (left != null) {
                    if (!left.reason().equals("git") || !sameOnDisk(real.resolve(e.getName()).normalize(), e, tar)) skipped.add(left);
                    continue;
                }
                Path target = root.resolve(e.getName()).normalize();
                if (!target.startsWith(root)) {
                    throw new IOException("refusing to extract tar member outside destination: " + e.getName());
                }
                checkParents(root, e.isDirectory() ? target : target.getParent(), e.getName());
                if (e.isDirectory()) {
                    Files.createDirectories(target);
                } else if (e.isSymbolicLink()) {
                    Path link = Path.of(e.getLinkName());
                    Files.createDirectories(target.getParent());
                    Files.deleteIfExists(target);
                    Files.createSymbolicLink(target, link);
                } else if (e.isLink()) {
                    Path src = root.resolve(e.getLinkName()).normalize();
                    if (!src.startsWith(root)) {
                        throw new IOException("refusing to extract tar member outside destination: " + e.getName()
                                + " -> " + e.getLinkName());
                    }
                    Files.createDirectories(target.getParent());
                    Files.copy(src, target, StandardCopyOption.REPLACE_EXISTING);
                } else if (e.isFile()) {
                    Files.createDirectories(target.getParent());
                    Files.copy(tar, target, StandardCopyOption.REPLACE_EXISTING);
                    chmod(target, e.getMode());
                    Files.setLastModifiedTime(target, e.getLastModifiedTime());
                }
            }
        }
        return skipped;
    }

    private static long tarOctal(byte[] h, int from, int length, String what) throws IOException {
        if ((h[from] & 0x80) != 0) throw new IOException("refusing to extract tar: base-256 " + what + " field not supported");
        int start = from;
        int end = from + length;
        while (start < end && (h[start] == 0 || h[start] == ' ')) start++;
        while (end > start && (h[end - 1] == 0 || h[end - 1] == ' ')) end--;
        long n = 0;
        for (int i = start; i < end; i++) {
            if (h[i] < '0' || h[i] > '7') throw new IOException("refusing to extract tar: " + what + " field is not octal");
            n = n * 8 + (h[i] - '0');
        }
        return n;
    }

    private static boolean isZero(byte[] data, long from) {
        if (from + 512 > data.length) return false;
        for (int i = (int) from; i < from + 512; i++) {
            if (data[i] != 0) return false;
        }
        return true;
    }

    private static long paxSize(byte[] data, int from, int length) throws IOException {
        long size = -1;
        int end = from + length;
        for (int at = from; at < end; ) {
            int space = at;
            long n = 0;
            while (space < end && data[space] >= '0' && data[space] <= '9' && n <= length) n = n * 10 + (data[space++] - '0');
            if (space >= end || data[space] != ' ' || n <= space - at + 1 || n > end - at || data[at + (int) n - 1] != '\n') {
                throw new IOException("refusing to extract tar: malformed PAX record");
            }
            String record = new String(data, space + 1, at + (int) n - space - 2, java.nio.charset.StandardCharsets.UTF_8);
            if (record.startsWith("GNU.sparse")) throw new IOException("refusing to extract tar: GNU sparse member");
            if (record.startsWith("size=")) {
                if (!record.substring(5).matches("[0-9]{1,18}")) throw new IOException("refusing to extract tar: size field is not decimal");
                size = Long.parseLong(record.substring(5));
            }
            at += (int) n;
        }
        return size;
    }

    /** Refuses what a tar library accepts or ignores; all SDKs use the same rules. */
    private static void checkTar(byte[] data) throws IOException {
        long pos = 0;
        long next = -1;
        while (true) {
            if (pos + 512 > data.length) throw new IOException("refusing to extract tar: truncated: no end-of-archive marker");
            if (isZero(data, pos)) {
                if (!isZero(data, pos + 512)) throw new IOException("refusing to extract tar: truncated: incomplete end-of-archive marker");
                return;
            }
            int at = (int) pos;
            long sum = 8 * ' ';
            for (int i = 0; i < 512; i++) {
                if (i < 148 || i >= 156) sum += data[at + i] & 0xff;
            }
            if (sum != tarOctal(data, at + 148, 8, "checksum")) {
                throw new IOException("refusing to extract tar: header checksum does not match");
            }
            char type = (char) (data[at + 156] & 0xff);
            if (type != 0 && "0125LKxg".indexOf(type) < 0) throw new IOException("refusing to extract tar: special member type");
            long size = tarOctal(data, at + 124, 12, "size");
            if ("LKxg".indexOf(type) < 0 && next >= 0) {
                size = next;
                next = -1;
            }
            if (size != 0 && "125".indexOf(type) >= 0) throw new IOException("refusing to extract tar: link or directory with data");
            if (size > data.length || pos + 512 + size > data.length) {
                throw new IOException("refusing to extract tar: truncated member");
            }
            if (type == 'x' || type == 'g') {
                long found = paxSize(data, at + 512, (int) size);
                if (type == 'x') next = found;
            }
            pos += 512 + (size + 511) / 512 * 512;
            if (pos > data.length) throw new IOException("refusing to extract tar: truncated member");
        }
    }

    private static List<String> tarParts(String name) {
        List<String> out = new ArrayList<>();
        for (String p : name.split("/")) {
            if (!p.isEmpty() && !p.equals(".")) out.add(p.toLowerCase(java.util.Locale.ROOT));
        }
        return out;
    }

    private static boolean through(Set<List<String>> links, List<String> parts, int upTo) {
        for (int i = 1; i <= upTo; i++) {
            if (links.contains(parts.subList(0, i))) return true;
        }
        return false;
    }

    private static IOException outside(String name) {
        return new IOException("refusing to extract tar member outside destination: " + name);
    }

    private static boolean leaves(List<String> key, String target, Set<List<String>> links) {
        if (target.isEmpty() || target.startsWith("/")) return true;
        List<String> stack = new ArrayList<>(key.subList(0, Math.max(0, key.size() - 1)));
        boolean crossed = false;
        for (String s : target.split("/")) {
            if (s.isEmpty() || s.equals(".")) continue;
            if (s.equals("..")) {
                // After a symlink, ".." does not mean what the text says.
                if (crossed || stack.isEmpty()) return true;
                stack.remove(stack.size() - 1);
            } else {
                stack.add(s.toLowerCase(java.util.Locale.ROOT));
                crossed = crossed || links.contains(stack);
            }
        }
        return false;
    }

    private static java.util.Map<Integer, Skipped> checkMembers(byte[] data, Path root, Path gitRoot) throws IOException {
        List<TarArchiveEntry> all = new ArrayList<>();
        Set<List<String>> links = new java.util.HashSet<>();
        try (TarArchiveInputStream tar = new TarArchiveInputStream(new ByteArrayInputStream(data))) {
            TarArchiveEntry e;
            while ((e = tar.getNextEntry()) != null) {
                all.add(e);
                if (e.isSymbolicLink()) links.add(tarParts(e.getName()));
            }
        }
        Set<List<String>> out = new java.util.HashSet<>();
        for (TarArchiveEntry e : all) {
            if (e.isSymbolicLink() && leaves(tarParts(e.getName()), e.getLinkName(), links)) out.add(tarParts(e.getName()));
        }
        Set<List<String>> files = new java.util.HashSet<>();
        Set<List<String>> gone = new java.util.HashSet<>();
        java.util.Map<Integer, Skipped> skipped = new java.util.LinkedHashMap<>();
        for (int i = 0; i < all.size(); i++) {
            TarArchiveEntry e = all.get(i);
            String name = e.getName();
            List<String> key = tarParts(name);
            if (name.startsWith("/") || key.contains("..")) throw outside(name);
            boolean drop = through(out, key, key.size() - 1);
            if (!drop) {
                if (through(links, key, key.size() - 1) || (!e.isSymbolicLink() && links.contains(key))) throw outside(name);
                drop = out.contains(key);
                if (e.isLink()) {
                    List<String> target = tarParts(e.getLinkName());
                    if (e.getLinkName().startsWith("/") || target.contains("..") || gone.contains(target)) {
                        drop = true;
                    } else if (!files.contains(target)) {
                        throw outside(name);
                    }
                }
            }
            if (drop) {
                gone.add(key);
                skipped.put(i, new Skipped(name, "outside"));
                continue;
            }
            if (e.isLink() || e.isFile() && !e.isSymbolicLink() && !e.isDirectory()) files.add(key);
            else files.remove(key);
            if (gitRoot != null && gitSensitive(gitRoot.resolve(name).normalize(), e)) {
                skipped.put(i, new Skipped(name, "git"));
                continue;
            }
            checkParents(root, root.resolve(e.isDirectory() ? name : parentOf(name)).normalize(), name);
        }
        return skipped;
    }

    /** Compare names as case-insensitive file systems and HFS+ do. */
    private static String gitName(String s) {
        return s.replaceAll("[\\u200c-\\u200f\\u202a-\\u202e\\u206a-\\u206f\\ufeff]", "")
                .toUpperCase(java.util.Locale.ROOT).toLowerCase(java.util.Locale.ROOT);
    }

    private static boolean gitSensitive(Path path, TarArchiveEntry e) {
        List<String> p = new ArrayList<>();
        for (Path part : path) p.add(gitName(part.toString()));
        int at = p.indexOf(".git");
        if (at < 0) return false;
        // A `.git` file or link redirects the repository.
        if (p.get(p.size() - 1).equals(".git")) return !e.isDirectory();
        List<String> after = p.subList(at + 1, p.size());
        String last = after.get(after.size() - 1);
        return e.isSymbolicLink() || after.contains("hooks") || Set.of("config", "config.worktree", "commondir", "gitdir").contains(last)
                || (last.equals("attributes") && after.size() > 1 && after.get(after.size() - 2).equals("info"));
    }

    private static boolean sameOnDisk(Path target, TarArchiveEntry e, TarArchiveInputStream tar) throws IOException {
        if (e.isDirectory()) return Files.isDirectory(target, LinkOption.NOFOLLOW_LINKS);
        if (e.isSymbolicLink()) return Files.isSymbolicLink(target) && Files.readSymbolicLink(target).toString().equals(e.getLinkName());
        return Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS) && java.util.Arrays.equals(Files.readAllBytes(target), tar.readAllBytes());
    }

    private static String parentOf(String name) {
        int slash = name.lastIndexOf('/');
        return slash < 0 ? "" : name.substring(0, slash);
    }

    /** Prevents writes through an existing symlink. */
    private static void checkParents(Path root, Path upTo, String name) throws IOException {
        if (upTo.equals(root)) return;
        Path at = root;
        for (Path part : root.relativize(upTo)) {
            at = at.resolve(part);
            if (Files.isSymbolicLink(at)) throw outside(name);
        }
    }

    private static void chmod(Path p, int mode) throws IOException {
        PosixFilePermission[] all = PosixFilePermission.values(); // OWNER_READ .. OTHERS_EXECUTE, 0400 .. 0001
        Set<PosixFilePermission> perms = new java.util.HashSet<>();
        for (int i = 0; i < 9; i++) {
            if ((mode & (0400 >> i)) != 0) perms.add(all[i]);
        }
        try {
            Files.setPosixFilePermissions(p, perms);
        } catch (UnsupportedOperationException ignored) {
            // non-POSIX file system
        }
    }
}
