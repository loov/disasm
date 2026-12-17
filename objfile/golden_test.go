package objfile

import (
	"bytes"
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

// dump keeps the full source path at each file transition and short
// filenames on instruction rows for readable diffs.
func dump(t *testing.T, bin *Binary, keep func(name string) bool) (full, kept []byte) {
	var all, some bytes.Buffer
	for i := range bin.Funcs {
		fn := &bin.Funcs[i]
		var b bytes.Buffer
		fmt.Fprintf(&b, "== %s %#x %d %s\n", fn.Name, fn.Addr, fn.Size, bin.FuncFile(fn.Addr))
		insts, err := bin.Disassemble(fn)
		if err != nil {
			fmt.Fprintf(&b, "error: %v\n", err)
		}
		prevFile := ""
		for _, ix := range insts {
			file, line := bin.PCToLine(ix.Addr)
			if file != prevFile && file != "" {
				fmt.Fprintf(&b, "@ %s\n", file)
			}
			prevFile = file
			fmt.Fprintf(&b, "%#x %d %q %q %q", ix.Addr, ix.Len, ix.Op, ix.Text, ix.GNU)
			if ix.HasRef && ix.Ref == 0 {
				b.WriteString(" hasref")
			}
			if ix.RefKnown {
				fmt.Fprintf(&b, " ref=%#x call=%v", ix.Ref, ix.Call)
			}
			fmt.Fprintf(&b, " %s:%d\n", path.Base(strings.ReplaceAll(file, "\\", "/")), line)
		}
		all.Write(b.Bytes())
		if keep(fn.Name) {
			some.Write(b.Bytes())
		}
	}
	return all.Bytes(), some.Bytes()
}

func fixturePaths(t testing.TB) []string {
	t.Helper()
	entries, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		paths = append(paths, filepath.Join("testdata", entry.Name()))
	}
	if len(paths) == 0 {
		t.Fatal("no binary fixtures")
	}
	return paths
}

// TestGolden checks every testdata binary against golden/<name>.txt:
// a summary line with the hash of the full dump, followed by the full
// text of the functions matching keepFunc, for readable diffs.
func TestGolden(t *testing.T) {
	paths := fixturePaths(t)
	goldens, err := os.ReadDir("testdata/golden")
	if err != nil && !(*update && os.IsNotExist(err)) {
		t.Fatal(err)
	}
	for _, g := range goldens {
		if name, ok := strings.CutSuffix(g.Name(), ".txt"); ok {
			if info, err := os.Stat(filepath.Join("testdata", name)); err != nil || !info.Mode().IsRegular() {
				t.Errorf("orphaned golden %s: %v", g.Name(), err)
			}
		}
	}
	for _, path := range paths {
		name := filepath.Base(path)
		t.Run(name, func(t *testing.T) {
			bin := open(t, path)
			full, kept := dump(t, bin, keepFunc)
			var out bytes.Buffer
			fmt.Fprintf(&out, "arch=%s funcs=%d sha256=%x\n", bin.Arch, len(bin.Funcs), sha256.Sum256(full))
			out.Write(kept)

			golden := filepath.Join("testdata", "golden", name+".txt")
			if dir := os.Getenv("OBJFILE_DUMP"); dir != "" {
				if err := os.MkdirAll(dir, 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, name+".txt"), full, 0644); err != nil {
					t.Fatal(err)
				}
			}
			if *update {
				if err := os.MkdirAll(filepath.Dir(golden), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(golden, out.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("%v (run with -update)", err)
			}
			if !bytes.Equal(want, out.Bytes()) {
				t.Errorf("golden mismatch; diff %s against -update output, or set OBJFILE_DUMP to compare full dumps", golden)
				t.Log(firstDiff(want, out.Bytes()))
			}
		})
	}
}

func keepFunc(name string) bool {
	return strings.HasPrefix(name, "main.") || strings.HasPrefix(name, "main/") || name == "main" || strings.HasPrefix(name, "_start") ||
		strings.HasPrefix(name, "Reset_Handler") || strings.HasPrefix(name, "runtime.memmove") ||
		strings.HasPrefix(name, "runtime.run")
}

func firstDiff(a, b []byte) string {
	al, bl := strings.Split(string(a), "\n"), strings.Split(string(b), "\n")
	for i := 1; i < min(len(al), len(bl)); i++ {
		if al[i] != bl[i] {
			return fmt.Sprintf("line %d:\n-%s\n+%s", i+1, al[i], bl[i])
		}
	}
	if len(al) == len(bl) {
		return fmt.Sprintf("only the summary differs:\n-%s\n+%s", al[0], bl[0])
	}
	return fmt.Sprintf("lengths differ: %d vs %d lines", len(al), len(bl))
}

func TestFirstDiff(t *testing.T) {
	got := firstDiff([]byte("old hash\nold body\n"), []byte("new hash\nnew body\n"))
	if !strings.Contains(got, "old body") || !strings.Contains(got, "new body") {
		t.Error(got)
	}
}
