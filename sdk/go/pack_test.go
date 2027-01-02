package qafas

import (
	"archive/tar"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
)

func write(t *testing.T, root, rel, body string) {
	t.Helper()
	full := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func members(t *testing.T, tarBytes []byte) map[string]*tar.Header {
	t.Helper()
	out := map[string]*tar.Header{}
	tr := tar.NewReader(bytes.NewReader(tarBytes))
	for {
		h, err := tr.Next()
		if err != nil {
			return out
		}
		out[h.Name] = h
	}
}

func names(t *testing.T, tarBytes []byte) []string {
	var n []string
	for k := range members(t, tarBytes) {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

func pack(t *testing.T, root string) []byte {
	t.Helper()
	b, err := PackWorkspace(root)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDefaultIgnoreExcludesSecretsAndBuildOutput(t *testing.T) {
	root := t.TempDir()
	write(t, root, "src/main.py", "x")
	write(t, root, ".git/config", "x")
	write(t, root, ".env", "OPENAI_API_KEY=sk-live")
	write(t, root, ".env.example", "OPENAI_API_KEY=")
	write(t, root, "node_modules/left-pad/index.js", "x")
	write(t, root, "dist/bundle.js", "x")
	write(t, root, "deploy/server.key", "x")
	write(t, root, ".ssh/id_rsa", "x")
	write(t, root, "credentials.json", "x")
	write(t, root, "debug.log", "x")

	got := names(t, pack(t, root))
	want := []string{".env.example", ".git/config", "src/main.py"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("members = %v, want %v", got, want)
	}
}

func TestSbxignoreAnchoredDirOnlyAndNegatedRules(t *testing.T) {
	root := t.TempDir()
	write(t, root, "src/main.py", "x")
	write(t, root, "secrets/db.json", "x") // dir-only rule "secrets/" excludes the whole tree
	write(t, root, "notes/keep.txt", "x")  // negated "!keep.txt" survives a broader exclude
	write(t, root, "notes/draft.txt", "x")
	write(t, root, "vendor/notes/draft.txt", "x") // anchored "notes/draft.txt" must NOT match this nested copy
	write(t, root, ".sbxignore", "secrets/\nnotes/draft.txt\n!keep.txt\n")

	got := names(t, pack(t, root))
	want := []string{".sbxignore", "notes/keep.txt", "src/main.py", "vendor/notes/draft.txt"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("members = %v, want %v", got, want)
	}
}

func TestExtraIgnoreAndRuleEngineDetails(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a.txt", "x")
	write(t, root, "b.tmp", "x")
	write(t, root, "sub/c.tmp", "x")
	write(t, root, "sub/d.txt", "x")
	write(t, root, ".sbxignore", "# a comment\n\n  \n*.tmp\n")
	b, err := PackWorkspace(root, "a.t?t")
	if err != nil {
		t.Fatal(err)
	}
	got := names(t, b)
	want := []string{".sbxignore", "sub/d.txt"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("members = %v, want %v", got, want)
	}
	if len(DefaultIgnore) != 24 || DefaultIgnore[0] != "node_modules" || DefaultIgnore[23] != "secrets*" {
		t.Fatalf("DefaultIgnore drifted from python/ts: %d entries", len(DefaultIgnore))
	}
}

func TestSymlinksTravelAsLinksAndAreNotFollowed(t *testing.T) {
	root := t.TempDir()
	write(t, root, "real/f.txt", "x")
	for name, target := range map[string]string{"linkdir": "real", "linkfile": "real/f.txt", "outside": "/etc/passwd"} {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	m := members(t, pack(t, root))
	for name, target := range map[string]string{"linkdir": "real", "linkfile": "real/f.txt", "outside": "/etc/passwd"} {
		h := m[name]
		if h == nil || h.Typeflag != tar.TypeSymlink || h.Linkname != target {
			t.Fatalf("%s = %+v, want symlink -> %s", name, h, target)
		}
	}
	if _, ok := m["linkdir/f.txt"]; ok {
		t.Fatal("a symlinked directory must not be descended into")
	}
	if m["real/f.txt"] == nil {
		t.Fatal("real/f.txt missing")
	}
}

func TestPackUnpackRoundTrip(t *testing.T) {
	src, dst := t.TempDir(), filepath.Join(t.TempDir(), "out")
	write(t, src, "a/b.txt", "hello")
	if err := os.Symlink("b.txt", filepath.Join(src, "a", "ln")); err != nil {
		t.Fatal(err)
	}
	if err := UnpackTar(pack(t, src), dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "a", "b.txt")); string(b) != "hello" {
		t.Fatalf("content = %q", b)
	}
	if l, _ := os.Readlink(filepath.Join(dst, "a", "ln")); l != "b.txt" {
		t.Fatalf("link = %q", l)
	}
}

func tarOf(t *testing.T, hs ...*tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range hs {
		if h.Typeflag == tar.TypeReg {
			h.Size = 1
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			tw.Write([]byte("x"))
		}
	}
	tw.Close()
	return buf.Bytes()
}

func TestUnpackRefusesEscapes(t *testing.T) {
	reg := func(name string) *tar.Header { return &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644} }
	cases := map[string][]*tar.Header{
		"../x":      {reg("../x")},
		"/abs/x":    {reg("/tmp/qafas-unpack-abs")},
		"a/../../x": {reg("a/../../x")},
	}
	for name, hs := range cases {
		dest := filepath.Join(t.TempDir(), "d")
		err := UnpackTar(tarOf(t, hs...), dest)
		if err == nil || !strings.Contains(err.Error(), "refusing to extract tar member outside destination") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if _, err := os.Stat("/tmp/qafas-unpack-abs"); err == nil {
		t.Fatal("absolute member was written")
	}
	// One bad member refuses the whole archive.
	dest := filepath.Join(t.TempDir(), "d")
	_ = UnpackTar(tarOf(t, reg("ok.txt"), reg("../bad")), dest)
	if _, err := os.Stat(filepath.Join(dest, "ok.txt")); err == nil {
		t.Fatal("nothing may be extracted from a refused archive")
	}
}

func TestUnpackRefusesMalformedArchives(t *testing.T) {
	reg := &tar.Header{Name: "a", Typeflag: tar.TypeReg, Mode: 0o644}
	ok := &tar.Header{Name: "ok.txt", Typeflag: tar.TypeReg, Mode: 0o644}
	sym := &tar.Header{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "sub", Mode: 0o777}
	through := &tar.Header{Name: "l/x", Typeflag: tar.TypeReg, Mode: 0o644}
	badSize := tarOf(t, ok, reg, sym)
	h := badSize[1024:1536]
	copy(h[124:136], "8          \x00")
	copy(h[148:156], "        ")
	sum := 0
	for _, b := range h {
		sum += int(b)
	}
	copy(h[148:156], fmt.Sprintf("%06o\x00 ", sum))
	for name, c := range map[string]struct {
		data []byte
		want string
	}{
		"non-octal size":             {badSize, "not octal"},
		"symlink then write through": {tarOf(t, ok, sym, through), "outside destination"},
		"no end marker":              {tarOf(t, ok)[:1024], "truncated"},
		"fifo":                       {tarOf(t, ok, &tar.Header{Name: "f", Typeflag: tar.TypeFifo}), "special member"},
	} {
		dest := filepath.Join(t.TempDir(), "d")
		if err := UnpackTar(c.data, dest); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(dest, "ok.txt")); err == nil {
			t.Errorf("%s: wrote a member of a refused archive", name)
		}
	}
}

func TestUnpackSkipsLinksThatLeave(t *testing.T) {
	reg := func(name string) *tar.Header { return &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644} }
	sym := func(name, to string) *tar.Header {
		return &tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: to, Mode: 0o777}
	}
	dest := t.TempDir()
	skipped, err := unpackTar(tarOf(t, sym("abs", "/etc"), sym("up", "../.."), sym("here", "."), sym("sneaky", "here/.."),
		reg("abs/passwd"), reg("sneaky/x"), &tar.Header{Name: "hard", Typeflag: tar.TypeLink, Linkname: "../x"},
		sym("in", "ok.txt"), reg("ok.txt")), dest)
	if err != nil {
		t.Fatal(err)
	}
	paths := skippedPaths(skipped, "outside")
	if want := []string{"abs", "abs/passwd", "hard", "sneaky", "sneaky/x", "up"}; !slices.Equal(paths, want) {
		t.Fatalf("skipped = %v", skipped)
	}
	entries, _ := os.ReadDir(dest)
	if len(entries) != 3 {
		t.Fatalf("entries = %v", entries)
	}
}

func skippedPaths(skipped []skippedMember, reason string) []string {
	var out []string
	for _, k := range skipped {
		if k.reason == reason {
			out = append(out, k.path)
		}
	}
	slices.Sort(out)
	return out
}

func TestUnpackLeavesGitHooksAndConfig(t *testing.T) {
	reg := func(name string) *tar.Header { return &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o755} }
	bad := []string{".git/anything", ".git/config", ".git/hooks/pre-commit", ".git/info/attributes", ".git/modules/m/hooks/x",
		".git/rebase-merge/git-rebase-todo", ".git/sequencer/todo", ".git/worktrees/w/gitdir", "a/.git", "sub/.GIT/Config"}
	good := []string{".git/objects/ab/cd", ".git/refs/heads/main", ".git/index", ".git/info/exclude", ".git/modules/m/HEAD", "config"}
	var hs []*tar.Header
	for _, n := range append(slices.Clone(bad), good...) {
		hs = append(hs, reg(n))
	}
	data := tarOf(t, hs...)
	dest := t.TempDir()
	write(t, dest, ".git/hooks/pre-commit", "mine")
	skipped, err := unpackTar(data, dest)
	if err != nil {
		t.Fatal(err)
	}
	if got := skippedPaths(skipped, "git"); !slices.Equal(got, bad) {
		t.Fatalf("skipped = %v", got)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, ".git/hooks/pre-commit")); string(b) != "mine" {
		t.Fatalf("hook = %q", b)
	}
	if _, err := os.Stat(filepath.Join(dest, ".git/config")); err == nil {
		t.Fatal("config was written")
	}
	for _, n := range good {
		if _, err := os.Stat(filepath.Join(dest, n)); err != nil {
			t.Fatal(err)
		}
	}
	if err := UnpackTar(data, dest, UnpackOptions{AllowGitConfig: true}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, ".git/hooks/pre-commit")); string(b) != "x" {
		t.Fatalf("hook = %q", b)
	}
}

func TestUnpackKeepsLocalFilesTheUploadLeavesOut(t *testing.T) {
	reg := func(name string) *tar.Header { return &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644} }
	data := tarOf(t, reg("build/new"), reg("build/out"), reg("app.js"))
	dest := t.TempDir()
	write(t, dest, "build/out", "mine")
	write(t, dest, "app.js", "mine")
	skipped, err := unpackTar(data, dest)
	if err != nil || !slices.Equal(skippedPaths(skipped, "local"), []string{"build/out"}) {
		t.Fatalf("skipped = %v, %v", skipped, err)
	}
	for name, want := range map[string]string{"build/out": "mine", "build/new": "x", "app.js": "x"} {
		if b, _ := os.ReadFile(filepath.Join(dest, name)); string(b) != want {
			t.Fatalf("%s = %q", name, b)
		}
	}
	if err := UnpackTar(data, dest, UnpackOptions{OverwriteIgnored: true}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "build/out")); string(b) != "x" {
		t.Fatalf("build/out = %q", b)
	}
	if left, _ := filepath.Glob(filepath.Join(dest, "*", ".sbx-pull-*")); len(left) > 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

func TestUnpackNeverLinksAFileItDidNotWrite(t *testing.T) {
	dest := t.TempDir()
	write(t, dest, ".git/config", "secret")
	skipped, err := unpackTar(tarOf(t, &tar.Header{Name: ".git/config", Typeflag: tar.TypeReg, Mode: 0o644},
		&tar.Header{Name: "x", Typeflag: tar.TypeLink, Linkname: ".git/config"}), dest)
	if err != nil || !slices.Equal(skippedPaths(skipped, "link"), []string{"x"}) {
		t.Fatalf("skipped = %v, %v", skipped, err)
	}
	if _, err := os.Lstat(filepath.Join(dest, "x")); err == nil {
		t.Fatal("x was linked to the local config")
	}
}
