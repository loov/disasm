package objfile

import (
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"os"
	"testing"
)

// Include representative inputs for formats absent from small fixtures.
func FuzzParse(f *testing.F) {
	for _, path := range fixturePaths(f) {
		info, err := os.Stat(path)
		if err != nil {
			f.Fatal(err)
		}
		if info.Size() >= 512<<10 {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	for _, seed := range compactSeeds(f) {
		f.Add(seed)
	}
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

// Keep frequently mutated headers and their code close together. The
// corresponding real executables exceed the fuzz engine's mutation buffer.
func compactSeeds(t testing.TB) [][]byte {
	pack := func(parts ...any) []byte {
		var data []byte
		for _, part := range parts {
			var err error
			data, err = binary.Append(data, binary.LittleEndian, part)
			if err != nil {
				t.Fatal(err)
			}
		}
		return data
	}
	const moCode = 32 + 72 + 80 + 24
	mo := pack(
		macho.FileHeader{Magic: macho.Magic64, Cpu: macho.CpuAmd64, Type: macho.TypeExec, Ncmd: 2, Cmdsz: moCode - 32}, uint32(0),
		macho.Segment64{Cmd: machoSegment64, Len: 152, Memsz: 1, Offset: moCode, Filesz: 1, Prot: 5, Nsect: 1},
		macho.Section64{Size: 1, Offset: moCode, Flags: machoPureInstructions},
		macho.SymtabCmd{Cmd: machoSymtab, Len: 24, Symoff: moCode + 1, Nsyms: 1, Stroff: moCode + 17, Strsize: 3},
		byte(0xc3), macho.Nlist64{Name: 1, Type: 15, Sect: 1}, []byte{0, 'f', 0})
	const peCode = 64 + 4 + 20 + 240 + 40
	dos := make([]byte, 64)
	copy(dos, "MZ")
	dos[60] = 64
	exe := pack(dos, []byte("PE\x00\x00"),
		pe.FileHeader{Machine: pe.IMAGE_FILE_MACHINE_AMD64, NumberOfSections: 1, PointerToSymbolTable: peCode + 1, NumberOfSymbols: 1, SizeOfOptionalHeader: 240},
		pe.OptionalHeader64{Magic: 0x20b, NumberOfRvaAndSizes: 16},
		pe.SectionHeader32{VirtualSize: 1, SizeOfRawData: 1, PointerToRawData: peCode, Characteristics: pe.IMAGE_SCN_MEM_EXECUTE},
		byte(0xc3), pe.COFFSymbol{Name: [8]byte{'f'}, SectionNumber: 1, Type: 0x20, StorageClass: 2}, uint32(4))
	// Two Go functions with a single nop each.
	tab := testPclntab([]byte{0, 2, 8, 0, 16, 8, 0})
	pcln, err := parsePclntab(tab, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := range pcln.nfunc + 1 {
		pc := uint32(wasmPCBase + i)
		pcln.order.PutUint32(pcln.functab[8*i:], pc)
		if i < pcln.nfunc {
			pcln.order.PutUint32(pcln.fn(i), pc)
		}
	}
	mod := append([]byte(wasmHeader), 1, 4, 1, 0x60, 0, 0, 3, 3, 2, 0, 0, 5, 3, 1, 0, 1)
	mod = append(mod, wasmSection(wasmSecCode, []byte{2, 3, 0, 1, 11, 3, 0, 1, 11})...)
	segment := appendUleb([]byte{1, 0, 0x41, 0, 11}, uint64(len(tab)))
	mod = append(mod, wasmSection(wasmSecData, append(segment, tab...))...)
	return [][]byte{mo, exe, mod, archiveSample("amd64", "go1.26", 1, 0, nil)}
}

func TestCompactSeeds(t *testing.T) {
	for i, seed := range compactSeeds(t) {
		b, err := Parse(seed)
		if err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
		if b.Arch == "wasm" {
			if b.Func("a") == nil || b.Func("b") == nil {
				t.Error("missing Go names")
			}
		} else if f := b.Func("f"); f == nil || len(f.Code()) != 1 {
			t.Errorf("seed %d: %v", i, b.Funcs)
		}
	}
}
