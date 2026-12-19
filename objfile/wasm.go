package objfile

import (
	"bytes"
	"debug/dwarf"
	"fmt"
	"strings"
	"sync"
	"unsafe"

	"github.com/eliben/watgo"
	"github.com/eliben/watgo/wasmir"
)

// WebAssembly has no virtual addresses. Func.Addr is the function's
// index in its module's function index space (imports first, then
// defined functions), which is what call instructions name, and
// Func.Size is the body size in bytes. Inst.Addr is whatever the
// module's own line table is keyed by: for a Go module the runtime's
// PC (function index plus wasmPCBase, shifted left 16, with the resume
// block below), for a module with DWARF the instruction's byte offset
// in the file, and otherwise the instruction's 1-based ordinal.
//
// A component (the component model's container, as TinyGo's wasip2
// target emits) shares the magic of a core module and carries its core
// modules nested inside; every one is loaded, and their functions are
// qualified by the module's name when there is more than one. In that
// case addresses carry the module index in their high 32 bits. DWARF
// offsets are then relative to the embedded module, whose section size
// is a u32, so they also fit in the low word.

// wasm section ids used by the loader.
const (
	wasmSecCustom = 0
	wasmSecImport = 2
	wasmSecMemory = 5
	wasmSecCode   = 10
	wasmSecData   = 11

	componentCoreModuleID = 1
	componentNestedID     = 4
)

// wasmPCBase is the first function "address" the Go linker assigned on
// wasm before Go 1.28 (funcValueOffset in cmd/link). Go 1.28 starts at
// zero; wasm pclntabs from both are mapped onto this base.
const wasmPCBase = 0x1000

// wasmModule is one core module and what it takes to read code out of
// it.
type wasmModule struct {
	data   []byte // the module's bytes, a slice of the file
	base   uint64 // offset in the file; zero for module-relative DWARF
	prefix uint64 // module index in the high word of public addresses
	// names maps the function index space to names, for resolving call
	// targets; imports first.
	names   []string
	imports int
	// pcln is the Go line table recovered from the data segments,
	// keyed by wasm PC; nil for non-Go modules.
	pcln *pclntab
	// debug holds the DWARF custom sections, which TinyGo and clang
	// emit instead of a pclntab, indexed on first use.
	debug     map[string][]byte
	codeStart uint64 // offset of the code section payload in data
	bodies    []codeRange
	lines     *lines
	linesOnce sync.Once
}

// codeRange is the position of one function body in the module: its
// bytes after the entry's size prefix, starting with the locals vector.
type codeRange struct{ start, size uint64 }

// wasmSeg is one active data segment: init is copied to linear-memory
// offset off at instantiation.
type wasmSeg struct {
	off  int64
	init []byte
}

func openWasm(data []byte) (*Binary, error) {
	modules := [][]byte{data}
	if isComponent(data) {
		var err error
		modules, err = coreModules(data)
		if err != nil {
			return nil, err
		}
		if len(modules) == 0 {
			return nil, fmt.Errorf("component holds no core module")
		}
	}
	bin := &Binary{Arch: "wasm", NoLayout: true}
	for i, mod := range modules {
		m, err := bin.loadWasmModule(mod, uint64(sliceOffset(data, mod)), i, len(modules) > 1)
		if err != nil {
			return nil, fmt.Errorf("core module %d: %w", i, err)
		}
		bin.wasm = append(bin.wasm, m)
	}
	return bin, nil
}

// sliceOffset returns where sub starts within data; sub must alias it.
func sliceOffset(data, sub []byte) int {
	if len(sub) == 0 {
		return 0
	}
	return int(uintptr(unsafe.Pointer(unsafe.SliceData(sub))) - uintptr(unsafe.Pointer(unsafe.SliceData(data))))
}

// loadWasmModule reads a module's sections: function bodies from the
// code section; names from the embedded Go pclntab when present (exact
// symbol names) and otherwise from the name section, whose names the
// Go linker sanitizes ("internal/abi.(*Type)" becomes
// "internal_abi.__Type_"). When qualify is set the names are prefixed
// by the module's own name, for components.
func (b *Binary) loadWasmModule(data []byte, base uint64, index int, qualify bool) (*wasmModule, error) {
	if len(data) < 8 || string(data[:4]) != "\x00asm" {
		return nil, fmt.Errorf("not a wasm module")
	}
	if string(data[4:8]) != "\x01\x00\x00\x00" {
		return nil, fmt.Errorf("unsupported wasm version or layer %x", data[4:8])
	}
	m := &wasmModule{data: data, base: base}
	if qualify {
		m.base = 0
		m.prefix = uint64(index) << 32
	}
	var (
		importNames    []string
		nameSec        = map[uint64]string{}
		moduleName     string
		segs           []wasmSeg
		memPages       uint64
		importedMemory bool
	)
	c := &wasmCursor{data: data, pos: 8}
	for c.pos < len(data) && !c.fail {
		id := c.byte()
		size := c.uint()
		start := c.pos
		payload := c.bytes(size)
		if c.fail {
			return nil, fmt.Errorf("truncated wasm section %d", id)
		}
		sec := &wasmCursor{data: payload}
		switch id {
		case wasmSecCustom:
			switch name := sec.name(); {
			case name == "name":
				moduleName = parseWasmNames(sec, nameSec)
			case strings.HasPrefix(name, ".debug_"):
				if m.debug == nil {
					m.debug = map[string][]byte{}
				}
				m.debug[name] = payload[sec.pos:]
			}
		case wasmSecImport:
			importNames, memPages, importedMemory = parseWasmImports(sec)
			if sec.fail || sec.pos != len(payload) {
				return nil, fmt.Errorf("malformed wasm import section")
			}
		case wasmSecMemory:
			if sec.uint() > 0 && !importedMemory {
				memPages = sec.limits()
			}
			if sec.fail {
				return nil, fmt.Errorf("malformed wasm memory section")
			}
		case wasmSecCode:
			m.codeStart = uint64(start)
			count := sec.uint()
			if sec.fail {
				return nil, fmt.Errorf("malformed wasm code section")
			}
			for range count {
				n := sec.uint()
				bodyStart := start + sec.pos
				sec.bytes(n)
				if sec.fail {
					// Checked inside the loop: the declared count is
					// attacker-controlled and reads past the end are
					// no-ops, so an unchecked loop would spin on a
					// huge count in a tiny section.
					return nil, fmt.Errorf("malformed wasm code section")
				}
				m.bodies = append(m.bodies, codeRange{uint64(bodyStart), n})
			}
		case wasmSecData:
			segs = parseWasmData(sec)
		}
	}
	if c.fail {
		return nil, fmt.Errorf("malformed wasm module")
	}

	prefix := ""
	if qualify {
		prefix = moduleName + "/"
		if moduleName == "" {
			prefix = fmt.Sprintf("module%d/", index)
		}
	}
	m.imports = len(importNames)
	m.names = make([]string, m.imports+len(m.bodies))
	for i, name := range importNames {
		m.names[i] = prefix + name
	}
	for i := range m.bodies {
		m.names[m.imports+i] = Demangle(nameSec[uint64(m.imports+i)])
	}
	if image := wasmImage(segs); image != nil {
		if t := findWasmLineTable(image, len(m.bodies)); t != nil {
			// On wasm a function's pclntab entry is its position in
			// code-section order, so the i-th entry names the i-th
			// defined function; a count mismatch means the layout
			// assumption does not hold and the name section stands.
			m.pcln = t
			i := 0
			t.funcs(func(name string, _, _ uint64) bool {
				m.names[m.imports+i] = name
				i++
				return true
			})
		}
	}
	for i, body := range m.bodies {
		idx := m.imports + i
		if m.names[idx] == "" {
			m.names[idx] = fmt.Sprintf("func%d", idx)
		}
		m.names[idx] = prefix + m.names[idx]
		b.Funcs = append(b.Funcs, Func{
			Name: m.names[idx],
			Addr: m.prefix | uint64(idx),
			Size: body.size,
			bin:  b,
			code: data[body.start : body.start+body.size],
			wasm: m,
		})
	}

	// One range from the start of initialized data to the end of the
	// initial memory, for recognizing address-valued constants: global
	// data, including bss past the initialized segments, lives there.
	// An ordinary large constant inside the range is masked too, an
	// inherent ambiguity of wasm's flat low address space.
	var lo, hi int64
	for i, s := range segs {
		if i == 0 || s.off < lo {
			lo = s.off
		}
		if end := s.off + int64(len(s.init)); end > hi {
			hi = end
		}
	}
	if memPages > 65536 {
		memPages = 65536 // wasm spec maximum; also keeps the multiply below in range
	}
	if memEnd := int64(memPages) * 64 * 1024; memEnd > hi {
		hi = memEnd
	}
	if lo < hi {
		b.addRange(uint64(lo), uint64(hi-lo))
	}
	// Go wasm PCs encode a function as wasmPCBase plus its position in
	// the code section, shifted left by 16, with a block index in the
	// low bits. Function bodies materialize such PCs as i64.const
	// immediates (resumption points, function values); covering the PC
	// space lets callers treat them as addresses.
	if m.pcln != nil {
		b.addRange(wasmPCBase<<16, uint64(len(m.bodies))<<16)
	}
	return m, nil
}

// wasmAddress splits a public function or instruction address into its
// core module and the index, PC or offset within that module.
func (b *Binary) wasmAddress(addr uint64) (*wasmModule, uint64) {
	if len(b.wasm) == 1 {
		return b.wasm[0], addr
	}
	i := addr >> 32
	if i >= uint64(len(b.wasm)) {
		return nil, 0
	}
	return b.wasm[i], uint64(uint32(addr))
}

func (m *wasmModule) funcFile(index uint64) string {
	if index < uint64(m.imports) || index >= uint64(len(m.names)) {
		return ""
	}
	i := index - uint64(m.imports)
	if m.pcln != nil {
		file, _ := m.pcToLine((wasmPCBase + i) << 16)
		return file
	}
	return m.lineTable().DeclFile(m.base + m.bodies[i].start)
}

// lookup resolves a local function index to its name and public address.
func (m *wasmModule) lookup(index uint64) (string, uint64) {
	if index < uint64(len(m.names)) {
		return m.names[index], m.prefix | index
	}
	return "", 0
}

// lineTable reads the DWARF line table from the module's custom
// sections on first use. Its addresses are offsets within the code
// section, shifted here to file offsets. nil when there is no DWARF,
// or when the addresses do not line up with the functions: wasm-opt
// and friends rewrite code without updating DWARF, and lines from a
// stale table would be confidently wrong.
func (m *wasmModule) lineTable() *lines {
	m.linesOnce.Do(func() {
		if m.debug[".debug_line"] == nil || m.debug[".debug_info"] == nil {
			return
		}
		data, err := dwarf.New(m.debug[".debug_abbrev"], m.debug[".debug_aranges"], nil,
			m.debug[".debug_info"], m.debug[".debug_line"], nil,
			m.debug[".debug_ranges"], m.debug[".debug_str"])
		if err != nil {
			return
		}
		for _, name := range []string{".debug_addr", ".debug_line_str", ".debug_str_offsets", ".debug_rnglists"} {
			if s := m.debug[name]; s != nil {
				_ = data.AddSection(name, s)
			}
		}
		shift := int64(m.base + m.codeStart)
		if !m.describesBodies(data) {
			return
		}
		m.lines = linesFromDWARF(data, shift)
	})
	return m.lines
}

// describesBodies reports whether the DWARF still matches the module:
// every subprogram entry names the start of a real function body. One
// that does not means the code moved after the debug info was written.
func (m *wasmModule) describesBodies(data *dwarf.Data) bool {
	starts := make(map[uint64]bool, len(m.bodies))
	for _, body := range m.bodies {
		starts[body.start-m.codeStart] = true
	}
	found := 0
	reader := data.Reader()
	for {
		entry, err := reader.Next()
		if err != nil {
			return false
		}
		if entry == nil {
			break
		}
		if entry.Tag != dwarf.TagSubprogram {
			continue
		}
		low, ok := entry.Val(dwarf.AttrLowpc).(uint64)
		if !ok || low == 0 {
			continue
		}
		if !starts[low] {
			return false
		}
		found++
	}
	return found > 0
}

// pcToLine maps an instruction address of this module to a position.
func (m *wasmModule) pcToLine(addr uint64) (string, int) {
	if m.pcln != nil {
		file, line := m.pcln.pcToLine(addr)
		if line < 0 {
			return "", 0
		}
		return file, line
	}
	return m.lineTable().At(addr)
}

// disassembleWasm renders one function body. watgo decodes whole
// modules only, so the body is wrapped into a synthetic single-function
// module and decoded; the instructions are rendered one at a time by
// wasmInstText, and give call targets, resume blocks and encoded sizes.
func (b *Binary) disassembleWasm(fn *Func) ([]Inst, error) {
	m := fn.wasm
	module, err := watgo.DecodeWASM(wrapWasmBody(fn.code))
	if err != nil {
		return nil, fmt.Errorf("decoding wasm body: %w", err)
	}
	f := module.Funcs[0]

	offsets := instructionOffsets(fn.code, f.Body)
	if offsets == nil {
		return nil, fmt.Errorf("cannot locate wasm instructions in body")
	}
	var blocks []int
	if m.pcln != nil {
		blocks = resumeBlocks(f.Body)
	}
	useDWARF := blocks == nil && m.lineTable() != nil
	index := int(fn.Addr-m.prefix) - m.imports

	// The body's final end closes the function and is not an
	// instruction of the listing.
	body := f.Body[:max(len(f.Body)-1, 0)]
	insts := make([]Inst, 0, len(body))
	for i := range body {
		in := &body[i]
		inst := Inst{Op: wasmOpNames[in.Kind], Text: wasmInstText(in), RefKnown: true, Len: offsets[i+1] - offsets[i]}
		switch {
		case useDWARF:
			inst.Addr = m.base + fn.wasmBody().start + uint64(offsets[i])
		case blocks != nil:
			inst.Addr = uint64(wasmPCBase+index)<<16 | uint64(blocks[i])
		default:
			inst.Addr = uint64(i + 1)
		}
		inst.Addr |= m.prefix
		switch in.Kind {
		case wasmir.InstrCall, wasmir.InstrReturnCall:
			inst.Call = true
			if name, addr := m.lookup(uint64(in.FuncIndex)); name != "" {
				inst.HasRef, inst.Ref = true, addr
				inst.Text = inst.Op + " " + name
			}
		case wasmir.InstrCallIndirect, wasmir.InstrReturnCallIndirect, wasmir.InstrCallRef, wasmir.InstrReturnCallRef:
			inst.Call = true
		}
		inst.GNU = inst.Text
		insts = append(insts, inst)
	}
	return insts, nil
}

// wasmBody is the position of the function's body in its module.
func (fn *Func) wasmBody() codeRange {
	return fn.wasm.bodies[int(fn.Addr-fn.wasm.prefix)-fn.wasm.imports]
}

// resumeBlocks returns the PC_B half of each Go PC. A dispatch table
// maps PC_B to block depth. Multiple PCs can resume at the same block,
// so use the first PC targeting each depth, including the default.
func resumeBlocks(body []wasmir.Instruction) []int {
	blocks := make([]int, len(body))
	depth, pc := 0, 0
	var dispatch *wasmir.Instruction
	var dispatchDepth int
	for i := range body {
		in := &body[i]
		switch in.Kind {
		case wasmir.InstrBlock, wasmir.InstrLoop, wasmir.InstrIf, wasmir.InstrTryTable:
			depth++
		case wasmir.InstrBrTable:
			if dispatch == nil && len(in.BranchTable) < 1<<16 && int64(in.BranchDefault) < int64(depth) {
				dispatch, dispatchDepth = in, depth
			}
		case wasmir.InstrEnd:
			if label := dispatchDepth - depth; dispatch != nil && label > 0 && uint32(label) <= dispatch.BranchDefault {
				// Go emits labels in increasing runs. The default comes
				// immediately after the final run. Ignore outer loop exits.
				for pc < len(dispatch.BranchTable) && dispatch.BranchTable[pc] < uint32(label) {
					pc++
				}
			}
			depth--
		}
		blocks[i] = pc
	}
	return blocks
}

// instructionOffsets returns byte positions relative to the body, including
// the final end. watgo's IR has no offsets. Walk the original immediates once
// so padded LEBs, section sizes and local declarations cannot distort lengths.
func instructionOffsets(code []byte, body []wasmir.Instruction) []int {
	locals := localsSize(code)
	if locals < 0 {
		return nil
	}
	c := wasmCursor{data: code, pos: locals}
	offsets := make([]int, len(body))
	for i := range body {
		offsets[i] = c.pos
		c.instruction(&body[i])
		if c.fail {
			return nil
		}
	}
	if c.pos != len(code) {
		return nil
	}
	return offsets
}

// instruction consumes one instruction already decoded by watgo. For vectors
// use the lengths of decoded slices so the walk is bounded by the IR.
func (c *wasmCursor) instruction(in *wasmir.Instruction) {
	switch c.byte() {
	case 0xfb, 0xfc, 0xfd:
		c.uint() // subopcode
	}
	switch in.Kind {
	case wasmir.InstrBlock, wasmir.InstrLoop, wasmir.InstrIf, wasmir.InstrTryTable:
		if in.BlockTypeUsesIndex {
			c.sint(33)
		} else {
			c.valueType()
		}
		if in.Kind == wasmir.InstrTryTable {
			c.uint()
			for range in.TryTableCatches {
				if c.byte() < 2 {
					c.uint()
				} // tag
				c.uint() // label
			}
		}
	case wasmir.InstrSelect:
		if in.SelectType != nil {
			c.uint()
			c.valueType()
		}
	case wasmir.InstrBrTable:
		c.uint()
		for range in.BranchTable {
			c.uint()
		}
		c.uint() // default
	case wasmir.InstrI32Const:
		c.sint(32)
	case wasmir.InstrI64Const:
		c.sint(64)
	case wasmir.InstrF32Const:
		c.bytes(4)
	case wasmir.InstrF64Const:
		c.bytes(8)
	case wasmir.InstrV128Const, wasmir.InstrI8x16Shuffle:
		c.bytes(16)
	case wasmir.InstrBrOnCast, wasmir.InstrBrOnCastFail:
		c.byte()
		c.uint()
		c.sint(33)
		c.sint(33)
	case wasmir.InstrRefCast, wasmir.InstrRefTest, wasmir.InstrRefNull:
		c.sint(33)
	case wasmir.InstrCallIndirect, wasmir.InstrReturnCallIndirect,
		wasmir.InstrMemoryInit, wasmir.InstrMemoryCopy, wasmir.InstrTableInit, wasmir.InstrTableCopy,
		wasmir.InstrStructGet, wasmir.InstrStructGetS, wasmir.InstrStructGetU, wasmir.InstrStructSet,
		wasmir.InstrArrayNewData, wasmir.InstrArrayNewElem, wasmir.InstrArrayNewFixed,
		wasmir.InstrArrayInitData, wasmir.InstrArrayInitElem, wasmir.InstrArrayCopy:
		c.uint()
		c.uint()
	default:
		switch {
		case wasmPlainOps[in.Kind]:
		case wasmMemOps[in.Kind]:
			if c.uint()&0x40 != 0 {
				c.uint()
			} // explicit memory
			c.uleb(64)
			if wasmMemLanes[in.Kind] {
				c.byte()
			}
		case strings.Contains(wasmOpNames[in.Kind], "_lane"):
			c.byte()
		default:
			c.uint() // remaining instructions take one index
		}
	}
}

// localsSize returns the byte length of the locals vector a function
// body starts with, or -1 when it is malformed.
func localsSize(body []byte) int {
	c := &wasmCursor{data: body}
	for range c.uint() {
		c.uint() // count
		c.valueType()
		// Checked inside the loop: the declared count is
		// attacker-controlled and reads past the end are no-ops, so an
		// unchecked loop would spin on a huge count in a short body.
		if c.fail {
			return -1
		}
	}
	if c.fail {
		return -1
	}
	return c.pos
}

// wrapWasmBody builds a minimal module holding body as its only
// function, under a synthetic void signature: the real signature lives
// in the original module's type section and is not needed to render
// the body.
func wrapWasmBody(body []byte) []byte {
	mod := []byte("\x00asm\x01\x00\x00\x00")
	mod = append(mod, 1, 4, 1, 0x60, 0, 0) // type section: () -> ()
	mod = append(mod, 3, 2, 1, 0)          // function section: [type 0]
	// Required for decoding memory.init and data.drop, even though the
	// synthetic module has no data and we do not validate segment indices.
	mod = append(mod, 12, 1, 0)
	entry := appendUleb([]byte{1}, uint64(len(body)))
	entry = append(entry, body...)
	mod = append(mod, 10)
	mod = appendUleb(mod, uint64(len(entry)))
	return append(mod, entry...)
}

// appendUleb appends v as an unsigned LEB128.
func appendUleb(dst []byte, v uint64) []byte {
	for {
		c := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			c |= 0x80
		}
		dst = append(dst, c)
		if v == 0 {
			return dst
		}
	}
}

// parseWasmImports records function names in index order and the
// minimum size of memory zero when it is imported.
func parseWasmImports(sec *wasmCursor) (names []string, pages uint64, hasMemory bool) {
	for range sec.uint() {
		module := sec.name()
		field := sec.name()
		switch sec.byte() {
		case 0x00: // function
			sec.uint()
			names = append(names, module+"."+field)
		case 0x01: // table
			sec.valueType()
			sec.limits()
		case 0x02: // memory
			if min := sec.limits(); !hasMemory {
				pages, hasMemory = min, true
			}
		case 0x03: // global
			sec.valueType()
			sec.byte()
		case 0x04: // tag
			sec.byte()
			sec.uint()
		default:
			sec.fail = true
		}
		if sec.fail {
			break
		}
	}
	return names, pages, hasMemory
}

// parseWasmNames reads the standard "name" custom section: the module
// name, which it returns, and the function names, filled into out by
// function index.
func parseWasmNames(sec *wasmCursor, out map[uint64]string) (module string) {
	for sec.pos < len(sec.data) && !sec.fail {
		id := sec.byte()
		sub := &wasmCursor{data: sec.bytes(sec.uint())}
		switch id {
		case 0: // module name
			module = sub.name()
		case 1: // function names
			for range sub.uint() {
				idx := sub.uint()
				name := sub.name()
				if sub.fail {
					break // huge declared count in a tiny subsection
				}
				out[idx] = name
			}
		}
	}
	return module
}

// parseWasmData returns the active data segments with constant
// offsets. Parsing stops at the first unsupported form; the segments
// only feed pclntab recovery and address recognition, both of which
// degrade gracefully.
func parseWasmData(sec *wasmCursor) []wasmSeg {
	var segs []wasmSeg
	for range sec.uint() {
		var memory uint64
		flags := sec.uint()
		switch flags {
		case 1: // passive
			sec.bytes(sec.uint())
			continue
		case 0, 2: // active
			if flags == 2 {
				memory = sec.uint()
			}
		default:
			return segs
		}
		var off int64
		switch sec.byte() {
		case 0x41: // i32.const
			off = int64(uint32(sec.sint(32)))
		case 0x42: // i64.const
			off = sec.sint(64)
		default:
			return segs
		}
		if sec.byte() != 0x0b { // end
			return segs
		}
		init := sec.bytes(sec.uint())
		if sec.fail {
			return segs
		}
		if memory != 0 || off < 0 || off > 1<<63-1-int64(len(init)) {
			continue
		}
		segs = append(segs, wasmSeg{off: off, init: init})
	}
	return segs
}

// wasmMaxImage caps the reconstructed linear-memory image used for
// pclntab recovery.
const wasmMaxImage int64 = 512 << 20

// wasmImage reconstructs the module's initialized memory from its
// active data segments, where a Go module's pclntab lives. It gives up
// on a segment placed implausibly far past the data actually present:
// a hostile module can name a huge offset with a few bytes of payload,
// and allocating for it is an OOM vector. The Go linker skips zero
// runs, emitting tens of thousands of small segments, so the image is
// larger than the initialized bytes by the zeroed data in between: a
// 50 MB module has 2 MB of gaps over 22 MB of segments. Several times
// the initialized size is still far from hostile.
func wasmImage(segs []wasmSeg) []byte {
	var end, total int64
	var hasPclntab bool
	for _, s := range segs {
		n := int64(len(s.init))
		if s.off < 0 || n > wasmMaxImage || s.off > wasmMaxImage-n || total > wasmMaxImage-n {
			return nil
		}
		if e := s.off + n; e > end {
			end = e
		}
		total += n
		hasPclntab = hasPclntab || mayStartPclntab(s.init)
	}
	if !hasPclntab || end <= 0 || end > 4*total+1<<20 {
		return nil
	}
	mem := make([]byte, end)
	for _, s := range segs {
		copy(mem[s.off:], s.init)
	}
	return mem
}

// A data segment can end in the middle of the magic. Count even a
// partial prefix here; validation happens on the reconstructed image.
func mayStartPclntab(data []byte) bool {
	for _, magic := range [][]byte{{0xf0, 0xff, 0xff, 0xff}, {0xf1, 0xff, 0xff, 0xff}} {
		if bytes.Contains(data, magic) {
			return true
		}
		for n := 1; n < len(magic); n++ {
			if bytes.HasSuffix(data, magic[:n]) {
				return true
			}
		}
	}
	return false
}

// isComponent reports whether data starts with a component header: the
// magic of a core module, with the component-model layer and version.
func isComponent(data []byte) bool {
	return len(data) >= 8 && string(data[:4]) == "\x00asm" &&
		data[4] == 0x0d && data[5] == 0x00 && data[6] == 0x01 && data[7] == 0x00
}

// coreModules returns every core module a component embeds, outermost
// first, descending into nested components. Modules are stored whole,
// so each one is returned as its own module binary, aliasing data.
func coreModules(data []byte) ([][]byte, error) {
	const maxDepth = 8
	var out [][]byte
	var collect func([]byte, int) error
	collect = func(data []byte, depth int) error {
		if depth > maxDepth {
			return fmt.Errorf("wasm component nesting exceeds %d", maxDepth)
		}
		if !isComponent(data) {
			return fmt.Errorf("invalid nested wasm component header")
		}
		c := &wasmCursor{data: data, pos: 8}
		for c.pos < len(data) {
			id := c.byte()
			payload := c.bytes(c.uint())
			if c.fail {
				return fmt.Errorf("truncated wasm component section %d", id)
			}
			switch id {
			case componentCoreModuleID:
				out = append(out, payload)
			case componentNestedID:
				if err := collect(payload, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := collect(data, 0); err != nil {
		return nil, err
	}
	return out, nil
}

// wasmCursor reads LEB128-encoded wasm structures. Reads past the end
// or over-long encodings set fail and return zeros, so callers check
// fail once instead of handling an error per read.
type wasmCursor struct {
	data []byte
	pos  int
	fail bool
}

func (c *wasmCursor) byte() byte {
	if c.pos >= len(c.data) {
		c.fail = true
		return 0
	}
	b := c.data[c.pos]
	c.pos++
	return b
}

// Counts, indices and section lengths are u32, even in a memory64 module.
func (c *wasmCursor) uint() uint64 { return c.uleb(32) }

func (c *wasmCursor) uleb(bits int) uint64 {
	var v uint64
	for shift := 0; shift < bits; shift += 7 {
		b := c.byte()
		if left := bits - shift; left <= 7 && b>>left != 0 {
			break
		}
		v |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return v
		}
	}
	c.fail = true
	return 0
}

func (c *wasmCursor) sint(bits int) int64 {
	var v int64
	for shift := 0; shift < bits; shift += 7 {
		b := c.byte()
		// The unused bits of the final byte must match its sign.
		if left := bits - shift; left <= 7 {
			mask := byte(0x7f) << (left - 1) & 0x7f
			if b&mask != 0 && b&mask != mask {
				break
			}
		}
		v |= int64(b&0x7f) << shift
		if b&0x80 == 0 {
			if b&0x40 != 0 {
				v |= -1 << (shift + 7)
			}
			return v
		}
	}
	c.fail = true
	return 0
}

// bytes reads n bytes as a slice into the underlying data.
func (c *wasmCursor) bytes(n uint64) []byte {
	if n > uint64(len(c.data)-c.pos) {
		c.fail = true
		return nil
	}
	b := c.data[c.pos : c.pos+int(n)]
	c.pos += int(n)
	return b
}

// name reads a length-prefixed UTF-8 name.
func (c *wasmCursor) name() string {
	return string(c.bytes(c.uint()))
}

// A typed reference includes a signed heap type after its prefix.
func (c *wasmCursor) valueType() {
	switch c.byte() {
	case 0x63, 0x64:
		c.sint(33)
	}
}

// limits consumes table or memory limits and returns the memory32 minimum.
func (c *wasmCursor) limits() uint64 {
	flags := c.byte()
	bits := 32
	if flags&4 != 0 {
		bits = 64
	}
	min := c.uleb(bits)
	if flags&1 != 0 {
		c.uleb(bits)
	}
	if bits == 64 {
		return 0
	}
	return min
}
