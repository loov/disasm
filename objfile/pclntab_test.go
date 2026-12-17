package objfile

import (
	"encoding/binary"
	"testing"
)

// Two Go 1.20 functions, each covering eight PCs in x.go.
func testPclntab(pctab []byte) []byte {
	data := []byte{0xf1, 0xff, 0xff, 0xff, 0, 0, 1, 8}
	for _, word := range []uint64{2, 1, 0, 72, 76, 80, 85, 85 + uint64(len(pctab))} {
		data = binary.LittleEndian.AppendUint64(data, word)
	}
	data = append(data, "a\x00b\x00"...)
	data = binary.LittleEndian.AppendUint32(data, 0)
	data = append(data, "x.go\x00"...)
	data = append(data, pctab...)
	for _, word := range []uint32{
		0, 20, 8, 56, 16,
		0, 0, 0, 0, 0, 1, 4, 0, 0,
		8, 2, 0, 0, 0, 1, 4, 0, 0,
	} {
		data = binary.LittleEndian.AppendUint32(data, word)
	}
	return data
}

func TestPclntabLayout(t *testing.T) {
	data := testPclntab([]byte{0, 2, 8, 0, 16, 8, 0})
	tab, err := parsePclntab(data, 100)
	if err != nil {
		t.Fatal(err)
	}
	for name, part := range map[string][]byte{"names": tab.funcnametab, "cu": tab.cutab, "files": tab.filetab, "pc": tab.pctab, "funcs": tab.functab, "data": tab.funcdata} {
		if len(part) != cap(part) {
			t.Errorf("%s can be extended past its end", name)
		}
	}
	for _, test := range []struct {
		name  string
		off   int
		value uint64
	}{
		{"count", 8, 1<<61 + 2}, {"header overlap", 32, 64}, {"out of order", 40, 71}, {"past end", 64, uint64(len(data) + 1)},
		{"descending PC", 92 + 8, 17}, {"duplicate PC", 92 + 8, 0}, {"bad function", 92 + 4, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			b := append([]byte(nil), data...)
			if test.off < 72 {
				binary.LittleEndian.PutUint64(b[test.off:], test.value)
			} else {
				binary.LittleEndian.PutUint32(b[test.off:], uint32(test.value))
			}
			if _, err := parsePclntab(b, 100); err == nil {
				t.Error("accepted corrupt table")
			}
		})
	}
	if _, err := parsePclntab(data[:92+16], 100); err == nil {
		t.Error("read past truncated table into spare capacity")
	}
	if _, err := parsePclntab(data, ^uint64(0)-15); err == nil {
		t.Error("accepted address overflow")
	}
}

func TestPclntabYieldPanic(t *testing.T) {
	tab, err := parsePclntab(testPclntab(nil), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if recover() != "consumer" {
			t.Error("lost consumer panic")
		}
	}()
	tab.funcs(func(string, uint64, uint64) bool { panic("consumer") })
}

func TestPclntabPositions(t *testing.T) {
	for _, tc := range []struct {
		name        string
		lineTable   []byte
		lineOff, cu uint32
		file        string
		line        int
	}{
		{"ordinary", []byte{16, 8, 0}, 4, 0, "x.go", 7},
		{"missing line", []byte{16, 8, 0}, 0, 0, "x.go", -1},
		{"missing cu", []byte{16, 8, 0}, 4, ^uint32(0), "", 7},
		{"wide cu", []byte{16, 8, 0}, 4, 1 << 30, "", 7},
		{"truncated", []byte{16}, 4, 0, "x.go", -1},
		{"oversize delta", []byte{0x90, 0x80, 0x80, 0x80, 0x10, 8, 0}, 4, 0, "x.go", -1},
		{"six bytes", []byte{0x90, 0x80, 0x80, 0x80, 0x80, 0, 8, 0}, 4, 0, "x.go", -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pctab := append([]byte{22, 2, 8, 0}, tc.lineTable...)
			if tc.cu == ^uint32(0) {
				pctab[1] = 4
			} // file 1 would wrap back to 0
			data := testPclntab(pctab)
			fn := data[85+len(pctab)+20:]
			binary.LittleEndian.PutUint32(fn[24:], tc.lineOff)
			binary.LittleEndian.PutUint32(fn[32:], tc.cu)
			tab, err := parsePclntab(data, 100)
			if err != nil {
				t.Fatal(err)
			}
			if file, line := tab.pcToLine(100); file != tc.file || line != tc.line {
				t.Errorf("got %q:%d, want %q:%d", file, line, tc.file, tc.line)
			}
		})
	}
}

func TestPclntabSharedTables(t *testing.T) {
	tab, err := parsePclntab(testPclntab([]byte{0, 2, 8, 0, 16, 2, 2, 5, 0}), 100)
	if err != nil {
		t.Fatal(err)
	}
	bin := Binary{pcln: tab}
	for _, tc := range []struct {
		pc   uint64
		line int
	}{{113, 8}, {101, 7}, {107, -1}, {108, 7}, {102, 8}} {
		if file, line := tab.pcToLine(tc.pc); file != "x.go" || line != tc.line {
			t.Errorf("pc %d: %s:%d", tc.pc, file, line)
		}
	}
	if n := testing.AllocsPerRun(100, func() { bin.PCToLine(102) }); n != 0 {
		t.Errorf("cached lookup made %v allocations", n)
	}
}

func BenchmarkPclntabSequential(b *testing.B) {
	const n = 4096
	pc := []byte{0, 2, 0x80, 0x20}
	for range n {
		pc = append(pc, 2, 1)
	}
	data := testPclntab(append(pc, 0))
	funcs := data[85+len(pc)+1:]
	binary.LittleEndian.PutUint32(funcs[8:], n)
	binary.LittleEndian.PutUint32(funcs[16:], n+8)
	binary.LittleEndian.PutUint32(funcs[56:], n)
	tab, err := parsePclntab(data, 0)
	if err != nil {
		b.Fatal(err)
	}
	bin := Binary{pcln: tab}
	b.ReportAllocs()
	for b.Loop() {
		for i := range n {
			if file, line := bin.PCToLine(uint64(i)); file != "x.go" || line != i {
				b.Fatalf("pc %d: %s:%d", i, file, line)
			}
		}
	}
}

func TestPclntabRelocatedText(t *testing.T) {
	tab, err := parsePclntab(testPclntab([]byte{0, 2, 8, 0, 16, 8, 0}), 100)
	if err != nil {
		t.Fatal(err)
	}
	var raw []byte
	for _, word := range []uint64{0, 8, 100, 8, 16, 200, 0, 0, 0} {
		raw = binary.LittleEndian.AppendUint64(raw, word)
	}
	tab.relocateText(raw)
	bin := Binary{pcln: tab}
	bin.addText(100, make([]byte, 8))
	bin.addText(200, make([]byte, 8))
	bin.finish()
	for name, addr := range map[string]uint64{"a": 100, "b": 200} {
		if fn := bin.Func(name); fn == nil || fn.Addr != addr || fn.Size != 8 {
			t.Errorf("%s at %d: %+v", name, addr, fn)
		}
		if file, line := bin.PCToLine(addr + 7); file != "x.go" || line != 7 {
			t.Errorf("pc %d: %s:%d", addr+7, file, line)
		}
	}
	for _, pc := range []uint64{108, 180, 208} {
		if file, line := bin.PCToLine(pc); file != "" || line != 0 {
			t.Errorf("gap at %d: %s:%d", pc, file, line)
		}
	}
}
