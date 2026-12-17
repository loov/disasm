package objfile

import (
	"bytes"
	"debug/elf"
	"os"
	"testing"
)

func TestNativeLineBounds(t *testing.T) {
	b := open(t, "testdata/testprog_linux_amd64")
	f := b.Func("main.main")
	if f == nil || b.FuncFile(f.Addr) == "" {
		t.Fatal("missing main.main")
	}
	if s := b.FuncFile(f.Addr + 1); s != "" {
		t.Errorf("interior declaration %q", s)
	}
	for _, f := range b.Funcs {
		if f.Size == 0 {
			continue
		}
		pc := f.Addr + f.Size - 1
		if _, line := b.pcln.pcToLine(pc); line < 0 {
			if file, line := b.PCToLine(pc); file != "" || line != 0 {
				t.Errorf("padding = %q %d", file, line)
			}
			return
		}
	}
	t.Fatal("no padding in fixture")
}

func TestELFScanCandidates(t *testing.T) {
	for _, arch := range []string{"amd64", "s390x"} {
		data, err := os.ReadFile("testdata/testprog_linux_" + arch)
		if err != nil {
			t.Fatal(err)
		}
		ef, err := elf.NewFile(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		tab := ef.Section(".gopclntab")
		sec := ef.Section(".rodata")
		if sec.Offset >= tab.Offset {
			t.Fatal("decoy must precede table")
		}
		copy(data[sec.Offset:], []byte{0xf1, 255, 255, 255, 0, 0, 1, 8})
		clear(data[sec.Offset+8 : sec.Offset+80])
		data = bytes.ReplaceAll(data, []byte(".gopclntab\x00"), []byte(".otherdata\x00"))
		b, err := Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		if b.pcln == nil || b.pcln.nfunc == 0 {
			t.Errorf("%s lost line table", arch)
		}
	}
}
func TestRuntimeTextBase(t *testing.T) {
	b := new(Binary)
	b.addText(0x1000, make([]byte, 0x100))
	b.addSym("runtime.text", 0x1040, 0, symText)
	if b.textAddr != 0x1040 {
		t.Errorf("base %#x", b.textAddr)
	}
}
