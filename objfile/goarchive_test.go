package objfile

import (
	"encoding/binary"
	"fmt"
	"testing"
)

// A one-byte function named f, with all four definition blocks delimited.
func archiveSample(arch, version string, kind, flags byte, edit func([]byte)) []byte {
	const symbols = goobjHdrSize + 1
	const index = symbols + goobjSymSize
	const data = index + 8
	obj := make([]byte, data+1)
	copy(obj, goobjMagic)
	put := binary.LittleEndian.PutUint32
	for i := range goobjNumBlk {
		off := symbols
		switch {
		case i > goobjBlkData:
			off = data + 1
		case i > goobjBlkDataIdx:
			off = data
		case i > goobjBlkSymdef:
			off = index
		}
		put(obj[20+4*i:], uint32(off))
	}
	obj[goobjHdrSize] = 'f'
	put(obj[symbols:], 1)
	put(obj[symbols+4:], goobjHdrSize)
	obj[symbols+10], obj[symbols+12] = kind, flags
	put(obj[index+4:], 1)
	obj[data] = 0xc3
	if edit != nil {
		edit(obj)
	}
	entry := append(fmt.Appendf(nil, "go object linux %s %s\n!\n", arch, version), obj...)
	hdr := fmt.Appendf(nil, "!<arch>\n%-48s%-10d%s\n", "_go_.o", len(entry), "`")
	return append(hdr, entry...)
}

func TestGoObjectVersions(t *testing.T) {
	for _, tc := range []struct {
		v           string
		kind, flags byte
		want        bool
	}{
		{"go1.23.1", 2, 0, false},
		{"go1.24", 2, 0, true},
		{"go1.26.4", 1, 32, false},
		{"go1.27rc1", 1, 32, true},
		{"go1.27.4", 1, 64, false},
	} {
		b, err := Parse(archiveSample("amd64", tc.v, tc.kind, tc.flags, nil))
		if err != nil {
			t.Fatal(err)
		}
		var name string
		if len(b.Funcs) > 0 {
			name, _ = b.Lookup(b.Funcs[0].Addr)
		}
		if (b.Func("f") != nil) != tc.want || (name == "f") != tc.want {
			t.Errorf("%+v funcs %v lookup %q", tc, b.Funcs, name)
		}
	}
}

func TestGoObjectInvalid(t *testing.T) {
	for name, edit := range map[string]func([]byte){
		"header":      func(o []byte) { o[20] = 0 },
		"stride":      func(o []byte) { o[20+4*4]-- },
		"extra index": func(o []byte) { o[20+4*13]-- },
		"name":        func(o []byte) { o[goobjHdrSize+5] = 0 },
		"name length": func(o []byte) { o[goobjHdrSize+1] = 2 },
		"extent":      func(o []byte) { o[len(o)-5] = 2 },
		"wasm":        nil,
	} {
		arch := "amd64"
		if name == "wasm" {
			arch = "wasm"
		}
		if b, err := Parse(archiveSample(arch, "go1.27.4", 1, 0, edit)); err == nil || b != nil {
			t.Errorf("accepted %s", name)
		}
	}
}
