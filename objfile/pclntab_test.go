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
