package objfile

import (
	"bytes"
	"debug/macho"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestMachSections(t *testing.T) {
	raw, err := os.ReadFile("testdata/testprog_darwin_arm64")
	if err != nil {
		t.Fatal(err)
	}
	f, err := macho.NewFile(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	data := slices.Clone(raw)
	text := f.Section("__text")
	for _, l := range f.Loads {
		if s, ok := l.(*macho.Segment); ok && s.Name == "__TEXT" {
			if text.Addr == s.Addr {
				t.Fatal("no gap")
			}
			b, err := Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			if b.Contains(s.Addr) || !b.Contains(text.Addr) || !b.Contains(f.Section("__bss").Addr) {
				t.Error("wrong loadable range")
			}
			off := bytes.Index(raw, l.Raw())
			copy(data[off+8:], "__TEXT_EXEC")
		}
	}
	if _, err := Parse(data); err != nil {
		t.Error(err)
	}
	for _, typ := range []byte{1, 11, 15} {
		data = slices.Clone(raw)
		table := data[f.ByteOrder.Uint32(f.Symtab.Raw()[8:]):]
		i := slices.IndexFunc(f.Symtab.Syms, func(s macho.Symbol) bool { return s.Name == "_main.main" || s.Name == "main.main" })
		if i < 0 {
			t.Fatal("no main symbol")
		}
		table[i*16+4] = typ
		table[i*16+5] = 0
		// Remove the independent source of function names.
		data[bytes.Index(raw, []byte("__gopclntab"))] = 'x'
		b, err := Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		if b.Func("main.main") != nil {
			t.Errorf("accepted n_type %d with no section", typ)
		}
	}
}

func TestMachCompanionIdentity(t *testing.T) {
	raw, err := os.ReadFile("testdata/testprog_darwin_arm64")
	if err != nil {
		t.Fatal(err)
	}
	f, err := macho.NewFile(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	main := slices.Clone(raw)
	for _, key := range []string{"__gopclntab", "__zdebug_info"} {
		main[bytes.Index(main, []byte(key))] = 'x'
	}
	var uuid int
	for _, l := range f.Loads {
		if f.ByteOrder.Uint32(l.Raw()) == 27 {
			uuid = bytes.Index(raw, l.Raw()) + 8
		}
	}
	if uuid == 0 {
		t.Fatal("no UUID")
	}
	for _, kind := range []string{"relative", "uuid", "cpu", "fat"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			if err := os.WriteFile("prog", main, 0600); err != nil {
				t.Fatal(err)
			}
			path := "prog.dSYM/Contents/Resources/DWARF/prog"
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			debug := slices.Clone(raw)
			switch kind {
			case "uuid":
				debug[uuid] ^= 1
			case "cpu":
				f.ByteOrder.PutUint32(debug[4:], machoCPUAmd64)
			case "fat":
				header := make([]byte, 32)
				for i, v := range []uint32{macho.MagicFat, 1, uint32(f.Cpu), f.SubCpu, 32, uint32(len(raw)), 0} {
					binary.BigEndian.PutUint32(header[i*4:], v)
				}
				debug = append(header, debug...)
			}
			if err := os.WriteFile(path, debug, 0600); err != nil {
				t.Fatal(err)
			}
			b := open(t, "prog")
			if kind == "relative" {
				t.Chdir(t.TempDir())
			}
			fn := b.Func("main.main")
			if fn == nil {
				t.Fatal("no main")
			}
			file, line := b.PCToLine(fn.Addr)
			want := kind == "relative" || kind == "fat"
			if (file != "" && line > 0) != want {
				t.Errorf("line = %q %d", file, line)
			}
		})
	}
}
