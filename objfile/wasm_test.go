package objfile

import (
	"debug/dwarf"
	"encoding/binary"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/eliben/watgo"
	"github.com/eliben/watgo/wasmir"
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

func TestWasmInstructionMetadata(t *testing.T) {
	// Redundant LEB groups are legal, and a long br_table crosses the
	// single-byte limit for the body size and the code section size.
	body := []byte{1, 1, 0x63, 0x80, 1, 0x41, 0x80, 0, 0x0e, 125}
	body = append(body, make([]byte, 126)...)
	body = append(body, 0x01, 0x0b)
	bin, err := Parse(wrapWasmBody(body))
	if err != nil {
		t.Fatal(err)
	}
	fn := &bin.Funcs[0]
	for _, debug := range []bool{false, true} {
		if debug {
			fn.wasm.lines = &lines{}
		}
		insts, err := bin.Disassemble(fn)
		if err != nil {
			t.Fatal(err)
		}
		if len(insts) != 3 {
			t.Fatalf("got %d instructions", len(insts))
		}
		next := fn.wasmBody().start + 5
		for i, want := range []int{3, 128, 1} {
			in := insts[i]
			if in.Len != want || in.GNU != in.Text || !in.RefKnown || in.Call || in.HasRef {
				t.Errorf("instruction %d = %+v, want length %d and native syntax", i, in, want)
			}
			if debug && in.Addr != next {
				t.Errorf("instruction %d at %d, want file offset %d", i, in.Addr, next)
			}
			next += uint64(want)
		}
	}
}

func TestWasmCalls(t *testing.T) {
	bin, err := Parse(wrapWasmBody([]byte{0, 0x10, 0, 0x11, 0, 0, 0x12, 0, 0x13, 0, 0, 0x14, 0, 0x15, 0, 0x0b}))
	if err != nil {
		t.Fatal(err)
	}
	insts, err := bin.Disassemble(&bin.Funcs[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(insts) != 6 {
		t.Fatalf("got %d calls", len(insts))
	}
	for i, in := range insts {
		direct := i == 0 || i == 2
		if !in.Call || in.HasRef != direct || in.Ref != 0 || direct && in.Text != in.Op+" func0" {
			t.Errorf("call %d = %+v", i, in)
		}
	}
}

func TestWasmBulkMemory(t *testing.T) {
	bin, err := Parse(wrapWasmBody([]byte{0, 0xfc, 8, 0, 0, 0xfc, 9, 0, 0x0b}))
	if err != nil {
		t.Fatal(err)
	}
	insts, err := bin.Disassemble(&bin.Funcs[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(insts) != 2 || insts[0].Op != "memory.init" || insts[1].Op != "data.drop" {
		t.Errorf("got %+v", insts)
	}
}

// Keep the immediate walker in step with the instruction catalog. The
// encoder supplies independent byte lengths for all canonical encodings.
func TestWasmInstructionCatalog(t *testing.T) {
	for kind, name := range wasmOpNames {
		in := wasmir.Instruction{Kind: kind}
		if kind == wasmir.InstrRefNull {
			in.RefType = wasmir.ValueType{Kind: wasmir.ValueKindRef, Nullable: true, HeapType: wasmir.HeapType{Kind: wasmir.HeapKindFunc}}
		}
		code, err := watgo.EncodeWASM(&wasmir.Module{
			Types: []wasmir.TypeDef{{Kind: wasmir.TypeDefKindFunc}},
			Funcs: []wasmir.Function{{Body: []wasmir.Instruction{in, {Kind: wasmir.InstrEnd}}}},
		})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		bin, err := Parse(code)
		if err != nil {
			t.Fatal(err)
		}
		body := bin.Funcs[0].Code()
		c := wasmCursor{data: body, pos: localsSize(body)}
		c.instruction(&in)
		if c.fail || c.pos != len(body)-1 {
			t.Errorf("%s: next offset %d in %x", name, c.pos, body)
		}
	}
}

func TestWasmResumePCs(t *testing.T) {
	// loop, three dispatch blocks, a br_table and a nested block.
	body := []byte{0, 3, 0x40, 2, 0x40, 2, 0x40, 2, 0x40, 0x0e, 5, 0, 0, 1, 1, 1, 2,
		0x0b, 1, 2, 0x40, 0x0b, 1, 0x0b, 1, 0x0b, 1, 0x0b, 1, 0x0b}
	bin, err := Parse(wrapWasmBody(body))
	if err != nil {
		t.Fatal(err)
	}
	// A table holding the function's entry selects resume-point PCs.
	functab := binary.LittleEndian.AppendUint32(nil, wasmPCBase<<16)
	bin.wasm[0].pcln = &pclntab{ver: 120, order: binary.LittleEndian, functab: functab}
	insts, err := bin.Disassemble(&bin.Funcs[0])
	if err != nil {
		t.Fatal(err)
	}
	var pcs []uint64
	for _, in := range insts {
		if in.Op == "nop" {
			pcs = append(pcs, in.Addr&0xffff)
		}
	}
	if !slices.Equal(pcs, []uint64{0, 0, 2, 5, 5}) {
		t.Errorf("resume PCs = %v", pcs)
	}
}

func TestWasmComponentAddresses(t *testing.T) {
	core := wrapWasmBody([]byte{0, 0x10, 0, 0x0b})
	component := []byte(componentHeader)
	for range 2 {
		component = append(component, wasmSection(componentCoreModuleID, core)...)
	}
	bin, err := Parse(component)
	if err != nil {
		t.Fatal(err)
	}
	// Each module has a source row covering its code. Distinguish the
	// declaration file from the first instruction's file.
	for i, m := range bin.wasm {
		file := bin.Funcs[i].Name
		m.lines = &lines{unbounded: []dwarf.Offset{0}, cache: map[dwarf.Offset]*unitLines{0: {
			rows:     []lineRow{{addr: m.base + m.bodies[0].start, end: m.base + m.bodies[0].start + m.bodies[0].size, file: file + ".c", line: 42}},
			declared: map[uint64]string{m.base + m.bodies[0].start: file + ".h"},
		}}}
	}
	for i := range bin.Funcs {
		fn := &bin.Funcs[i]
		insts, err := bin.Disassemble(fn)
		if err != nil {
			t.Fatal(err)
		}
		in := insts[0]
		if name, base := bin.Lookup(in.Ref); name != fn.Name || base != fn.Addr || !in.HasRef || in.Text != "call "+name {
			t.Errorf("%s: call %+v resolves to %q at %d", fn.Name, in, name, base)
		}
		if got := bin.FuncFile(fn.Addr); got != fn.Name+".h" {
			t.Errorf("%s: declaration in %q", fn.Name, got)
		}
		if file, line := bin.PCToLine(in.Addr); file != fn.Name+".c" || line != 42 {
			t.Errorf("%s: instruction in %q:%d", fn.Name, file, line)
		}
	}
	if file, _ := bin.PCToLine(^uint64(0)); file != "" {
		t.Errorf("unexpected source for invalid core: %q", file)
	}
}

func TestWasmGoFuncFile(t *testing.T) {
	bin := open(t, buildFixture(t, "wasip1", "wasm", ""))
	fn := bin.Func("main.main")
	if fn == nil {
		t.Fatal("missing main.main")
	}
	if file := bin.FuncFile(fn.Addr); !strings.HasSuffix(file, "main.go") {
		t.Errorf("main.main declared in %q", file)
	}
}

func TestWasmPartialDWARF(t *testing.T) {
	// One matching subprogram followed by an unknown abbreviation code.
	abbrev := []byte{1, 0x2e, 0, 0x11, 1, 0, 0, 0}
	info := []byte{13, 0, 0, 0, 4, 0, 0, 0, 0, 0, 4, 1, 9, 0, 0, 0, 2}
	data, err := dwarf.New(abbrev, nil, nil, info, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := wasmModule{bodies: []codeRange{{start: 9}}}
	if m.describesBodies(data) {
		t.Error("accepted a partial DWARF traversal")
	}
}

func TestWasmSplitPclntab(t *testing.T) {
	header := []byte{0xf1, 0xff, 0xff, 0xff, 0, 0, 1, 8}
	for i := 1; i < len(header); i++ {
		mem := wasmImage([]wasmSeg{{init: header[:i]}, {off: int64(i), init: header[i:]}})
		if !slices.Equal(mem, header) {
			t.Errorf("header split at %d: recovered %x", i, mem)
		}
	}
}

func TestWasmPclntabCandidates(t *testing.T) {
	data, err := os.ReadFile(buildFixture(t, "wasip1", "wasm", ""))
	if err != nil {
		t.Fatal(err)
	}
	c := wasmCursor{data: data, pos: 8}
	for c.pos < len(data) {
		start := c.pos
		id := c.byte()
		section := c.bytes(c.uint())
		if id != wasmSecData {
			continue
		}
		image := wasmImage(parseWasmData(&wasmCursor{data: section}))
		// Put a plausible but invalid Go header in front of the real one.
		copy(image, []byte{0xf1, 0xff, 0xff, 0xff, 0, 0, 1, 8})
		payload := appendUleb([]byte{1, 0, 0x41, 0, 0x0b}, uint64(len(image)))
		mod := append(slices.Clone(data[:start]), wasmSection(id, append(payload, image...))...)
		bin, err := Parse(mod)
		if err != nil {
			t.Fatal(err)
		}
		if bin.Func("main.main") == nil {
			t.Error("early header masked real wasm pclntab")
		}
		return
	}
	t.Fatal("missing data section")
}

func TestWasmLegacyPclntab(t *testing.T) {
	// 1.16 uses a different header and pointer-sized _func entries.
	legacy := make([]byte, 128)
	copy(legacy, []byte{0xfa, 0xff, 0xff, 0xff, 0, 0, 1, 4})
	for i, v := range map[int]uint32{8: 1, 32: 40, 36: 40, 40: wasmPCBase, 44: 12, 48: wasmPCBase + 1, 52: wasmPCBase} {
		binary.LittleEndian.PutUint32(legacy[i:], v)
	}
	if tab, _ := findWasmLineTable(legacy, 1); tab != nil {
		t.Error("interpreted legacy table as Go 1.18+")
	}
}

// TestWasmPCConstants checks that the Go PCs function bodies embed as
// i64.const immediates fall inside Contains, in each linker encoding.
func TestWasmPCConstants(t *testing.T) {
	// n bounds the function index or handle.
	isPC := map[string]func(v, n uint64) bool{
		// Go 1.27 and earlier: (0x1000 + index) << 16.
		"old": func(v, n uint64) bool { return v>>16 >= wasmPCBase && v>>16-wasmPCBase < n },
		// Go 1.28: 1<<63 + index<<16.
		"wasm": func(v, n uint64) bool { return v>>63 == 1 && (v<<1)>>17 < n },
		// wasm32: handle<<32 | logical PC, with the text at the top.
		"wasm32": func(v, n uint64) bool { return v>>32 != 0 && v>>32 <= n && uint32(v) >= 0xff000000 },
	}
	for _, tc := range []struct {
		name, kind string
		path       func(t *testing.T) string
	}{
		{"testprog_wasip1", "old", func(*testing.T) string { return "testdata/testprog_wasip1.wasm" }},
		// Built by the current toolchain: either encoding.
		{"fixture", "", func(t *testing.T) string { return buildFixture(t, "wasip1", "wasm", "") }},
		{"testprog_wasip1_wasm32", "wasm32", func(*testing.T) string { return "testdata/testprog_wasip1_wasm32.wasm" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := open(t, tc.path(t))
			kind := tc.kind
			if kind == "" {
				// A wrong guess finds no constants of that kind.
				kind = "wasm"
				if bin.Contains(wasmPCBase << 16) {
					kind = "old"
				}
			}
			found := 0
			for i := range bin.Funcs {
				insts, err := bin.Disassemble(&bin.Funcs[i])
				if err != nil {
					t.Fatal(err)
				}
				for _, in := range insts {
					text, ok := strings.CutPrefix(in.Text, "i64.const ")
					if !ok {
						continue
					}
					v, err := strconv.ParseInt(text, 10, 64)
					if err != nil || !isPC[kind](uint64(v), uint64(len(bin.Funcs))) {
						continue
					}
					found++
					if !bin.Contains(uint64(v)) {
						t.Errorf("%s: PC constant %#x not in Contains", bin.Funcs[i].Name, uint64(v))
					}
				}
			}
			if found == 0 {
				t.Errorf("no %s PC constants found", kind)
			}
			if kind != "old" && bin.Contains(wasmPCBase<<16) {
				t.Errorf("%s claims the pre-1.28 PC range", kind)
			}
		})
	}
}
