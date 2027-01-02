package qafas

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func realTree(t *testing.T, root string, modules bool) {
	t.Helper()
	put := func(rel, body string, mode os.FileMode) {
		write(t, root, rel, body)
		if err := os.Chmod(filepath.Join(root, rel), mode); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, rel string) {
		if err := os.Symlink(target, filepath.Join(root, rel)); err != nil {
			t.Fatal(err)
		}
	}
	put("deep/"+strings.Repeat("d", 60)+"/"+strings.Repeat("e", 60)+"/"+strings.Repeat("f", 120)+".txt", "long", 0o644)
	put("name with spaces \u00fcn\u00efcode.txt", "u", 0o644)
	put("run.sh", "#!/bin/sh\n", 0o755)
	link("run.sh", "run-link")
	if err := os.Mkdir(filepath.Join(root, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !modules {
		return
	}
	put("node_modules/pkg/bin/tool.js", "t", 0o755)
	for _, d := range []string{"node_modules/.bin"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link("../pkg/bin/tool.js", "node_modules/.bin/tool")
}

func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == root {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			out[rel] = "link " + target
			return err
		case d.IsDir():
			out[rel] = "dir"
		default:
			info, err := d.Info()
			if err != nil {
				return err
			}
			body, err := os.ReadFile(p)
			out[rel] = fmt.Sprintf("file %v %s", info.Mode()&0o111 != 0, body)
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRoundTripRealTree(t *testing.T) {
	for name, formats := range map[string][]string{"gnu": {"gnu", "gnutar"}, "pax": {"pax"}, "sdk": nil} {
		t.Run(name, func(t *testing.T) {
			src, dest := t.TempDir(), t.TempDir()
			realTree(t, src, formats != nil)
			var data []byte
			if formats == nil {
				data = pack(t, src)
			}
			for _, format := range formats {
				cmd := exec.Command("tar", "--format="+format, "-cf", "-", "-C", src, ".")
				cmd.Env = append(os.Environ(), "COPYFILE_DISABLE=1")
				if out, err := cmd.Output(); err == nil {
					data = out
					break
				}
			}
			if data == nil {
				t.Skip("this tar cannot write the format")
			}
			for range 2 {
				if err := UnpackTar(data, dest); err != nil {
					t.Fatal(err)
				}
				if got, want := snapshot(t, dest), snapshot(t, src); !reflect.DeepEqual(got, want) {
					t.Fatalf("got %v\nwant %v", got, want)
				}
			}
		})
	}
}
