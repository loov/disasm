package objfile

import (
	"bytes"
	"debug/elf"
	"debug/pe"
	"encoding/binary"
	"os"
	"slices"
	"testing"
)

func TestELFSections(t *testing.T) {
	raw, err := os.ReadFile("testdata/testprog_linux_amd64")
	if err != nil {
		t.Fatal(err)
	}
	ef, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	ord := ef.ByteOrder
	header := func(data []byte, name string) []byte {
		i := slices.Index(ef.Sections, ef.Section(name))
		return data[ord.Uint64(data[40:])+uint64(i)*64:]
	}
	for _, tc := range []struct {
		name   string
		offset int
		value  uint64
	}{
		{".symtab", 40, 0}, {".symtab", 40, 1}, {".symtab", 56, 1}, {".symtab", 32, ef.Section(".symtab").Size - 1},
		{".text", 24, uint64(len(raw))},
	} {
		data := slices.Clone(raw)
		ord.PutUint64(header(data, tc.name)[tc.offset:], tc.value)
		if b, err := Parse(data); b != nil || err == nil {
			t.Errorf("accepted %v", tc)
		}
	}
	data := slices.Clone(raw)
	ord.PutUint16(data[16:], uint16(elf.ET_REL))
	if _, err := Parse(data); err == nil {
		t.Error("accepted relocatable")
	}
	data = slices.Clone(raw)
	ord.PutUint32(header(data, ".symtab")[4:], uint32(elf.SHT_DYNSYM))
	b, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.syms) <= b.pcln.nfunc {
		t.Error("missing dynamic symbols")
	}
	data = slices.Clone(raw)
	copy(header(data, ".text")[:4], header(data, ".rodata")[:4])
	b, err = Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b.texts[0].data, raw[ef.Section(".text").Offset:ef.Section(".text").Offset+ef.Section(".text").Size]) {
		t.Error("lost executable bytes with duplicated section name")
	}
}
func TestUnsupportedELFEncoding(t *testing.T) {
	for _, tc := range []struct {
		name    string
		machine elf.Machine
	}{
		{"arduino.elf", elf.EM_AVR}, {"testprog_linux_s390x", elf.EM_XTENSA}, {"testprog_linux_s390x", elf.EM_ARM},
	} {
		data, err := os.ReadFile("testdata/" + tc.name)
		if err != nil {
			t.Fatal(err)
		}
		if tc.machine == elf.EM_AVR {
			data[36] = 100
		} else {
			binary.BigEndian.PutUint16(data[18:], uint16(tc.machine))
		}
		if b, err := Parse(data); b != nil || err == nil {
			t.Errorf("accepted %v", tc.machine)
		}
	}
}

func TestPETruncatedCode(t *testing.T) {
	data, err := os.ReadFile("testdata/testprog_windows_amd64.exe")
	if err != nil {
		t.Fatal(err)
	}
	f, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	ord := binary.LittleEndian
	off := ord.Uint32(data[60:]) + 24 + uint32(f.SizeOfOptionalHeader)
	if string(data[off:off+5]) != ".text" {
		t.Fatal("unexpected first section")
	}
	ord.PutUint32(data[off+20:], uint32(len(data)))
	if b, err := Parse(data); err == nil || b != nil {
		t.Error("accepted missing code")
	}
}

func TestCOFFFunction(t *testing.T) {
	for _, tc := range []struct {
		s    pe.Symbol
		want bool
	}{
		{pe.Symbol{Name: ".text", StorageClass: 3}, false},
		{pe.Symbol{Name: "L", StorageClass: 6}, false},
		{pe.Symbol{Name: ".L1"}, false},
		{pe.Symbol{Name: "table", Type: 4}, false},
		{pe.Symbol{Name: "assembly"}, true},
		{pe.Symbol{Name: "main", Type: 0x20}, true},
	} {
		if coffFunction(&tc.s, ".text") != tc.want {
			t.Errorf("%+v", tc)
		}
	}
}
