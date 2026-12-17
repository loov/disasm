package objfile

import (
	"os"
	"path/filepath"
	"testing"
)

// Include representative inputs for formats absent from small fixtures.
func FuzzParse(f *testing.F) {
	for _, path := range fixturePaths(f) {
		info, err := os.Stat(path)
		if err != nil {
			f.Fatal(err)
		}
		switch filepath.Base(path) {
		case "testprog_darwin_arm64", "testprog_windows_amd64.exe", "testprog_wasip1.wasm":
		default:
			if info.Size() >= 512<<10 {
				continue
			}
		}
		data, err := os.ReadFile(path)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Add(archiveSample("amd64", "go1.26", 1, 0, nil))
	f.Add([]byte("!<arch>\n"))
	f.Add([]byte("\x00asm\x01\x00\x00\x00"))
	f.Add([]byte("\x00asm\x0d\x00\x01\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		bin, err := Parse(data)
		if err != nil {
			return
		}
		for i := range min(len(bin.Funcs), 64) {
			fn := &bin.Funcs[i]
			insts, err := bin.Disassemble(fn)
			if fn.wasm == nil {
				if err != nil {
					t.Fatal(err)
				}
				if n := len(fn.Code()); n == 0 || uint64(n) != fn.Size {
					t.Fatalf("size %d, got %d bytes", fn.Size, n)
				}
				covered := uint64(0)
				for _, in := range insts {
					if in.Len <= 0 || in.Addr != fn.Addr+covered {
						t.Fatalf("noncontiguous instruction at %#x, length %d", in.Addr, in.Len)
					}
					covered += uint64(in.Len)
				}
				if covered != fn.Size {
					t.Fatalf("decoded %d of %d bytes", covered, fn.Size)
				}
			}
			for _, in := range insts[:min(len(insts), 64)] {
				bin.PCToLine(in.Addr)
			}
			bin.FuncFile(fn.Addr)
			bin.Lookup(fn.Addr)
			bin.DataSym(fn.Addr)
		}
	})
}
