package objfile

import (
	"slices"
	"testing"
)

const wasmHeader = "\x00asm\x01\x00\x00\x00"
const componentHeader = "\x00asm\x0d\x00\x01\x00"

func wasmSection(id byte, payload []byte) []byte {
	return append(appendUleb([]byte{id}, uint64(len(payload))), payload...)
}

func TestWasmMalformedSections(t *testing.T) {
	core := slices.Clip([]byte(wasmHeader))
	component := slices.Clip(append([]byte(componentHeader), wasmSection(componentCoreModuleID, core)...))
	deep := component
	for range 10 {
		deep = append([]byte(componentHeader), wasmSection(componentNestedID, deep)...)
	}
	for name, data := range map[string][]byte{
		"unknown version":      []byte("\x00asm\x02\x00\x00\x00"),
		"truncated import":     append(core, wasmSecImport, 2, 1, 1),
		"missing code count":   append(core, wasmSecCode, 0),
		"truncated code count": append(core, wasmSecCode, 1, 0x80),
		"oversize section":     append(core, wasmSecCode, 0x81, 0x80, 0x80, 0x80, 0x10, 0),
		"truncated component":  append(component, componentCoreModuleID, 1),
		"component depth":      append(component, wasmSection(componentNestedID, deep)...),
		"nested layer":         append(component, wasmSection(componentNestedID, core)...),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(data); err == nil {
				t.Error("Parse accepted malformed wasm")
			}
		})
	}
}

func TestWasmMemory(t *testing.T) {
	// A typed table and global followed by an imported function and memory.
	imports := []byte{4, 0, 0, 1, 0x63, 0x80, 1, 0, 0, 0, 0, 3, 0x64, 0, 0, 1, 'm', 1, 'f', 0, 0, 0, 0, 2, 0, 1}
	bin, err := Parse(append([]byte(wasmHeader), wasmSection(wasmSecImport, imports)...))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := bin.Lookup(0); got != "m.f" {
		t.Errorf("first import = %q", got)
	}
	if !bin.Contains(65535) || bin.Contains(65536) {
		t.Error("incorrect imported memory bounds")
	}
	if n := localsSize([]byte{1, 1, 0x63, 0x80, 1, 0x0b}); n != 5 {
		t.Errorf("localsSize = %d, want 5", n)
	}

	data := []byte{4, 0, 0x41, 0, 0x0b, 1, 'a', 0, 0x41, 0x80, 8, 0x0b, 1, 'b', 2, 1, 0x41, 0, 0x0b, 1, 'c', 0, 0x41, 0x7f, 0x0b, 1, 'd'}
	bin, err = Parse(append([]byte(wasmHeader), wasmSection(wasmSecData, data)...))
	if err != nil {
		t.Fatal(err)
	}
	if !bin.Contains(0) || !bin.Contains(0xffffffff) || bin.Contains(1<<32) {
		t.Error("incorrect active segment bounds")
	}
	segs := parseWasmData(&wasmCursor{data: data})
	if len(segs) != 3 || string(segs[2].init) != "d" || segs[2].off != 0xffffffff {
		t.Errorf("memory 0 segments = %v", segs)
	}
}

func TestWasmNoLayout(t *testing.T) {
	bin, err := Parse(wrapWasmBody([]byte{0, 0x0b}))
	if err != nil {
		t.Fatal(err)
	}
	if !bin.NoLayout || bin.Contains(wasmPCBase<<16) {
		t.Error("memoryless wasm claims native layout or Go PC range")
	}
}

func TestWasmLEBWidth(t *testing.T) {
	for _, bits := range []int{32, 33, 64} {
		var enc []byte
		for range (bits - 1) / 7 {
			enc = append(enc, 0x80)
		}
		sign := byte(1) << ((bits - 1) % 7)
		for _, last := range []byte{sign - 1, sign, 0x7f} {
			c := wasmCursor{data: append(enc, last)}
			c.sint(bits)
			if c.fail != (last == sign) {
				t.Errorf("s%d final %#x: fail=%t", bits, last, c.fail)
			}
		}
		c := wasmCursor{data: append(enc, sign<<1)}
		c.uleb(bits)
		if !c.fail {
			t.Errorf("u%d accepted an overflowing final byte", bits)
		}
	}
}

func TestWasmMemoryLanes(t *testing.T) {
	for op := byte(0x54); op <= 0x5b; op++ {
		for _, lane := range []byte{0, 1} {
			bin, err := Parse(wrapWasmBody([]byte{0, 0xfd, op, 0, 2, lane, 0x0b}))
			if err != nil {
				t.Fatal(err)
			}
			insts, err := bin.Disassemble(&bin.Funcs[0])
			if err != nil {
				t.Fatal(err)
			}
			in := insts[0]
			want := in.Op + " offset=2 " + utoa(uint64(lane))
			if in.Text != want {
				t.Errorf("got %q, want %q", in.Text, want)
			}
		}
	}
}
