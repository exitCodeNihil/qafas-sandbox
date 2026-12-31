package qafas

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// DefaultIgnore is what never leaves the machine: build output and caches (big,
// reproducible), then secrets (small, catastrophic). Same list, same order as
// sdk/python and sdk/ts.
var DefaultIgnore = []string{"node_modules", ".venv", "venv", "__pycache__", "target", "dist", "build", ".next", ".cache",
	"*.log", ".env", ".env.*", "!.env.example", "*.pem", "*.key", "id_rsa*", ".aws", ".ssh", ".gnupg",
	".netrc", ".npmrc", ".pypirc", "credentials*", "secrets*"}

type ignoreRule struct {
	re       *regexp.Regexp
	dirOnly  bool
	anchored bool
	negate   bool
}

// compileIgnoreRule: `#` comments, `!` re-includes, a trailing `/` for directories
// only, a `/` anywhere anchors the pattern to the workspace root instead of the basename.
func compileIgnoreRule(line string) *ignoreRule {
	p := strings.TrimSpace(line)
	if p == "" || strings.HasPrefix(p, "#") {
		return nil
	}
	negate := strings.HasPrefix(p, "!")
	if negate {
		p = p[1:]
	}
	dirOnly := strings.HasSuffix(p, "/")
	if dirOnly {
		p = p[:len(p)-1]
	}
	anchored := strings.Contains(p, "/")
	p = strings.TrimPrefix(p, "/")
	if p == "" {
		return nil
	}
	pat := strings.ReplaceAll(regexp.QuoteMeta(p), `\*`, "[^/]*")
	pat = strings.ReplaceAll(pat, `\?`, "[^/]")
	return &ignoreRule{re: regexp.MustCompile("^" + pat + "$"), dirOnly: dirOnly, anchored: anchored, negate: negate}
}

func compileIgnore(lines []string) []*ignoreRule {
	var rules []*ignoreRule
	for _, l := range lines {
		if r := compileIgnoreRule(l); r != nil {
			rules = append(rules, r)
		}
	}
	return rules
}

// isIgnored: last matching rule wins, so `!.env.example` survives `.env.*`.
func isIgnored(rules []*ignoreRule, rel string, isDir bool) bool {
	name := rel[strings.LastIndex(rel, "/")+1:]
	ignored := false
	for _, r := range rules {
		if r.dirOnly && !isDir {
			continue
		}
		subject := name
		if r.anchored {
			subject = rel
		}
		if r.re.MatchString(subject) {
			ignored = !r.negate
		}
	}
	return ignored
}

// PackWorkspace returns an uncompressed tar of cwd (relative, "/"-separated names;
// symlinks kept as links, never followed) honouring DefaultIgnore, cwd/.sbxignore and
// extraIgnore, in that order, with the same rule engine as sdk/python and sdk/ts.
//
// ponytail: buffers the whole tar in memory; stream into the request body
// (io.Pipe + Sandbox.UploadTar taking an io.Reader) if a very large workspace needs it.
func PackWorkspace(cwd string, extraIgnore ...string) ([]byte, error) {
	lines := append([]string(nil), DefaultIgnore...)
	if b, err := os.ReadFile(filepath.Join(cwd, ".sbxignore")); err == nil {
		lines = append(lines, strings.Split(string(b), "\n")...)
	}
	lines = append(lines, extraIgnore...)
	rules := compileIgnore(lines)

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if _, err := os.Stat(cwd); err != nil {
		return nil, err
	}
	if err := packDir(tw, rules, cwd, ""); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func packDir(tw *tar.Writer, rules []*ignoreRule, abs, rel string) error {
	entries, err := os.ReadDir(abs) // sorted by name
	if err != nil {
		if rel == "" {
			return err
		}
		return nil // like os.walk: an unreadable subdirectory is skipped
	}
	var subdirs []string
	if rel != "" && len(entries) == 0 {
		st, err := os.Stat(abs)
		if err != nil {
			return err
		}
		return tw.WriteHeader(&tar.Header{Name: rel + "/", Typeflag: tar.TypeDir, Mode: int64(st.Mode().Perm()), ModTime: st.ModTime()})
	}
	for _, e := range entries {
		r := e.Name()
		if rel != "" {
			r = rel + "/" + r
		}
		full := filepath.Join(abs, e.Name())
		switch {
		case e.Type()&fs.ModeSymlink != 0:
			isDir := false
			if st, err := os.Stat(full); err == nil && st.IsDir() {
				isDir = true
			}
			if isIgnored(rules, r, isDir) {
				continue
			}
			target, err := os.Readlink(full)
			if err != nil {
				return err
			}
			if err := addEntry(tw, e, r, target, ""); err != nil {
				return err
			}
		case e.IsDir():
			if !isIgnored(rules, r, true) {
				subdirs = append(subdirs, e.Name())
			}
		case e.Type().IsRegular():
			if isIgnored(rules, r, false) {
				continue
			}
			if err := addEntry(tw, e, r, "", full); err != nil {
				return err
			}
		}
		// sockets, fifos and devices are not workspace content
	}
	for _, d := range subdirs {
		r := d
		if rel != "" {
			r = rel + "/" + d
		}
		if err := packDir(tw, rules, filepath.Join(abs, d), r); err != nil {
			return err
		}
	}
	return nil
}

// addEntry writes a symlink entry (linkname set) or a regular file (full set).
func addEntry(tw *tar.Writer, e fs.DirEntry, name, linkname, full string) error {
	info, err := e.Info()
	if err != nil {
		return err
	}
	h, err := tar.FileInfoHeader(info, linkname)
	if err != nil {
		return err
	}
	h.Name = name
	h.Uname, h.Gname = "", ""
	h.AccessTime, h.ChangeTime = time.Time{}, time.Time{} // keeps the header plain ustar
	if err := tw.WriteHeader(h); err != nil {
		return err
	}
	if full == "" {
		return nil
	}
	f, err := os.Open(full)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(tw, f)
	return err
}

var octalField = regexp.MustCompile(`^[0-7]*$`)

func tarOctal(field []byte, what string) (int64, error) {
	if field[0]&0x80 != 0 {
		return 0, fmt.Errorf("refusing to extract tar: base-256 %s field not supported", what)
	}
	s := strings.Trim(string(field), "\x00 ")
	if !octalField.MatchString(s) {
		return 0, fmt.Errorf("refusing to extract tar: %s field is not octal", what)
	}
	n, _ := strconv.ParseInt("0"+s, 8, 64)
	return n, nil
}

func paxSize(records []byte) (int64, error) {
	size := int64(-1)
	for len(records) > 0 {
		length, _, _ := strings.Cut(string(records), " ")
		end, err := strconv.Atoi(length)
		if err != nil || end <= len(length)+1 || end > len(records) || records[end-1] != '\n' {
			return 0, errors.New("refusing to extract tar: malformed PAX record")
		}
		key, value, _ := strings.Cut(string(records[len(length)+1:end-1]), "=")
		if strings.HasPrefix(key, "GNU.sparse") {
			return 0, errors.New("refusing to extract tar: GNU sparse member")
		}
		if key == "size" {
			if size, err = strconv.ParseInt(value, 10, 64); err != nil || size < 0 {
				return 0, errors.New("refusing to extract tar: size field is not decimal")
			}
		}
		records = records[end:]
	}
	return size, nil
}

// checkTar refuses what a tar library accepts or ignores; all SDKs use the same rules.
func checkTar(data []byte) error {
	var zero [512]byte
	truncated := errors.New("refusing to extract tar: truncated archive")
	for pos, next := int64(0), int64(-1); ; {
		if pos+512 > int64(len(data)) {
			return truncated
		}
		h := data[pos : pos+512]
		if bytes.Equal(h, zero[:]) {
			if pos+1024 > int64(len(data)) || !bytes.Equal(data[pos+512:pos+1024], zero[:]) {
				return truncated
			}
			return nil
		}
		sum := int64(8 * ' ')
		for i, b := range h {
			if i < 148 || i >= 156 {
				sum += int64(b)
			}
		}
		if want, err := tarOctal(h[148:156], "checksum"); err != nil {
			return err
		} else if want != sum {
			return errors.New("refusing to extract tar: header checksum does not match")
		}
		if !strings.ContainsRune("\x000125LKxg", rune(h[156])) {
			return fmt.Errorf("refusing to extract tar: special member type %q", h[156])
		}
		size, err := tarOctal(h[124:136], "size")
		if err != nil {
			return err
		}
		meta := strings.ContainsRune("LKxg", rune(h[156]))
		if !meta && next >= 0 {
			size, next = next, -1
		}
		if size != 0 && strings.ContainsRune("125", rune(h[156])) {
			return errors.New("refusing to extract tar: link or directory with data")
		}
		if size < 0 || size > int64(len(data)) {
			return truncated
		}
		if (h[156] == 'x' || h[156] == 'g') && pos+512+size <= int64(len(data)) {
			found, err := paxSize(data[pos+512 : pos+512+size])
			if err != nil {
				return err
			}
			if h[156] == 'x' {
				next = found
			}
		}
		pos += 512 + (size+511)/512*512
		if pos > int64(len(data)) {
			return truncated
		}
	}
}

func tarParts(name string) []string {
	var out []string
	for _, p := range strings.Split(name, "/") {
		if p != "" && p != "." {
			out = append(out, strings.ToLower(p))
		}
	}
	return out
}

// checkOnDisk prevents writes through an existing symlink.
func checkOnDisk(destAbs string, h *tar.Header) error {
	var parts []string
	for _, p := range strings.Split(h.Name, "/") {
		if p != "" && p != "." {
			parts = append(parts, p)
		}
	}
	if h.Typeflag != tar.TypeDir && len(parts) > 0 {
		parts = parts[:len(parts)-1]
	}
	at := destAbs
	for _, p := range parts {
		at = filepath.Join(at, p)
		if st, err := os.Lstat(at); err == nil && st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to extract tar member outside destination: %s", h.Name)
		}
	}
	return nil
}

func leaves(key []string, target string, links map[string]bool) bool {
	if target == "" || path.IsAbs(target) {
		return true
	}
	var stack []string
	if len(key) > 0 {
		stack = slices.Clone(key[:len(key)-1])
	}
	crossed := false
	for _, s := range strings.Split(target, "/") {
		switch s {
		case "", ".":
		case "..":
			// After a symlink, ".." does not mean what the text says.
			if crossed || len(stack) == 0 {
				return true
			}
			stack = stack[:len(stack)-1]
		default:
			stack = append(stack, strings.ToLower(s))
			crossed = crossed || links[strings.Join(stack, "/")]
		}
	}
	return false
}

// UnpackOptions are the optional choices of UnpackTar and Download.
type UnpackOptions struct {
	// AllowGitConfig writes git hooks and config, which git runs on this machine.
	AllowGitConfig bool
}

var hfsIgnorable = regexp.MustCompile("[\u200c-\u200f\u202a-\u202e\u206a-\u206f\ufeff]")

type skippedMember struct{ path, reason string }

func memberBody(data []byte, i int) io.Reader {
	tr := tar.NewReader(bytes.NewReader(data))
	for range i + 1 {
		if _, err := tr.Next(); err != nil {
			return bytes.NewReader(nil)
		}
	}
	return tr
}

// gitName compares names as case-insensitive file systems and HFS+ do.
func gitName(s string) string {
	s = strings.ReplaceAll(hfsIgnorable.ReplaceAllString(s, ""), "\ufb01", "fi")
	return strings.ToLower(strings.ToUpper(s))
}

func gitSensitive(parts []string, kind byte) bool {
	p := make([]string, len(parts))
	for i, s := range parts {
		p[i] = gitName(s)
	}
	at := slices.Index(p, ".git")
	if at < 0 {
		return false
	}
	if p[len(p)-1] == ".git" { // a `.git` file or link redirects the repo
		return kind != tar.TypeDir
	}
	after := p[at+1:]
	switch after[len(after)-1] {
	case "config", "config.worktree", "commondir", "gitdir":
		return true
	case "attributes":
		if len(after) > 1 && after[len(after)-2] == "info" {
			return true
		}
	}
	return kind == tar.TypeSymlink || slices.Contains(after, "hooks")
}

func sameOnDisk(target string, h *tar.Header, body io.Reader) bool {
	st, err := os.Lstat(target)
	if err != nil {
		return false
	}
	switch h.Typeflag {
	case tar.TypeDir:
		return st.IsDir()
	case tar.TypeSymlink:
		link, err := os.Readlink(target)
		return err == nil && link == h.Linkname
	case tar.TypeReg:
		if !st.Mode().IsRegular() || st.Size() != h.Size {
			return false
		}
		have, err := os.ReadFile(target)
		want, err2 := io.ReadAll(body)
		return err == nil && err2 == nil && bytes.Equal(have, want)
	}
	return false
}

func checkMembers(data []byte, destAbs string, allowGitConfig bool) (map[int]bool, []skippedMember, error) {
	root, err := filepath.EvalSymlinks(destAbs)
	if err != nil {
		return nil, nil, err
	}
	var all []*tar.Header
	links := map[string]bool{}
	tr := tar.NewReader(bytes.NewReader(data))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		all = append(all, h)
		if h.Typeflag == tar.TypeSymlink {
			links[strings.Join(tarParts(h.Name), "/")] = true
		}
	}
	out := map[string]bool{}
	for _, h := range all {
		if key := tarParts(h.Name); h.Typeflag == tar.TypeSymlink && leaves(key, h.Linkname, links) {
			out[strings.Join(key, "/")] = true
		}
	}
	under := func(set map[string]bool, parts []string) bool {
		for i := 1; i < len(parts); i++ {
			if set[strings.Join(parts[:i], "/")] {
				return true
			}
		}
		return false
	}
	files, gone, skip := map[string]bool{}, map[string]bool{}, map[int]bool{}
	var skipped []skippedMember
	for i, h := range all {
		refused := fmt.Errorf("refusing to extract tar member outside destination: %s", h.Name)
		key := tarParts(h.Name)
		name := strings.Join(key, "/")
		if path.IsAbs(h.Name) || slices.Contains(key, "..") {
			return nil, nil, refused
		}
		drop := under(out, key)
		if !drop {
			if under(links, key) || h.Typeflag != tar.TypeSymlink && links[name] {
				return nil, nil, refused
			}
			drop = out[name]
			if h.Typeflag == tar.TypeLink {
				target := tarParts(h.Linkname)
				if path.IsAbs(h.Linkname) || slices.Contains(target, "..") || gone[strings.Join(target, "/")] {
					drop = true
				} else if !files[strings.Join(target, "/")] {
					return nil, nil, refused
				}
			}
		}
		if drop {
			gone[name], skip[i] = true, true
			skipped = append(skipped, skippedMember{h.Name, "outside"})
			continue
		}
		files[name] = h.Typeflag == tar.TypeReg || h.Typeflag == tar.TypeLink
		var real []string
		for _, p := range strings.Split(h.Name, "/") {
			if p != "" && p != "." {
				real = append(real, p)
			}
		}
		if !allowGitConfig && gitSensitive(append(strings.Split(root, string(filepath.Separator)), real...), h.Typeflag) {
			skip[i] = true
			if !sameOnDisk(filepath.Join(append([]string{root}, real...)...), h, memberBody(data, i)) {
				skipped = append(skipped, skippedMember{h.Name, "git"})
			}
			continue
		}
		if err := checkOnDisk(destAbs, h); err != nil {
			return nil, nil, err
		}
	}
	return skip, skipped, nil
}

// UnpackTar extracts a tar (as produced by PackWorkspace or Sandbox.DownloadTar) into
// dest, refusing any member that would land outside it, and symlinks whose target
// escapes it (defence in depth: a compromised or misbehaving host is exactly who this
// guards against). It checks all members first, and skips outside links, git hooks and config.
func UnpackTar(data []byte, dest string, opts ...UnpackOptions) error {
	skipped, err := unpackTar(data, dest, opts...)
	for _, r := range [][2]string{{"outside", "link(s) that point outside the folder"}, {"git", "git hook or config file(s)"}} {
		var paths []string
		for _, k := range skipped {
			if k.reason == r[0] {
				paths = append(paths, k.path)
			}
		}
		if len(paths) > 0 {
			log.Printf("qafas: %d %s were not copied: %s", len(paths), r[1], strings.Join(paths[:min(3, len(paths))], ", "))
		}
	}
	return err
}

func unpackTar(data []byte, dest string, opts ...UnpackOptions) ([]skippedMember, error) {
	if err := checkTar(data); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return nil, err
	}
	destAbs, err := filepath.Abs(dest)
	if err != nil {
		return nil, err
	}
	in := func(root, p string) bool { return p == root || strings.HasPrefix(p, root+string(filepath.Separator)) }
	refuse := func(name string) error {
		return fmt.Errorf("refusing to extract tar member outside destination: %s", name)
	}
	skip, skipped, err := checkMembers(data, destAbs, len(opts) > 0 && opts[0].AllowGitConfig)
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(bytes.NewReader(data))
	for i := 0; ; i++ {
		h, err := tr.Next()
		if err == io.EOF {
			return skipped, nil
		}
		if err != nil {
			return nil, err
		}
		if skip[i] {
			continue
		}
		if path.IsAbs(h.Name) || filepath.IsAbs(h.Name) {
			return nil, refuse(h.Name)
		}
		target := filepath.Join(destAbs, filepath.FromSlash(h.Name))
		if !in(destAbs, target) {
			return nil, refuse(h.Name)
		}
		if err := checkOnDisk(destAbs, h); err != nil {
			return nil, err
		}
		mode := h.FileInfo().Mode().Perm()
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, mode|0o700); err != nil {
				return nil, err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return nil, err
			}
			os.Remove(target) // never write through an existing symlink
			f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode|0o600)
			if err != nil {
				return nil, err
			}
			_, err = io.Copy(f, tr)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return nil, err
			}
		case tar.TypeSymlink:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return nil, err
			}
			os.Remove(target)
			if err := os.Symlink(h.Linkname, target); err != nil {
				return nil, err
			}
		case tar.TypeLink:
			src := filepath.Join(destAbs, filepath.FromSlash(h.Linkname))
			if !in(destAbs, src) {
				return nil, refuse(h.Name)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return nil, err
			}
			os.Remove(target)
			if err := os.Link(src, target); err != nil {
				return nil, err
			}
		}
		// other member types (devices, fifos, PAX globals) are ignored
	}
}
