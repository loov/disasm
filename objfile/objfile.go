// Package objfile loads executables into a format-independent
// representation: the architecture, the functions with their machine
// code, symbol lookups, source positions from the Go pclntab or DWARF,
// and a disassembler for the code.
//
// Open reads files on Darwin and Linux and reads them into memory elsewhere.
// It indexes symbols and may scan data sections or rebuild wasm memory for
// Go line tables. DWARF lines are read on demand. The first disassembly of
// Xtensa code scans functions for literal pools.
package objfile

import (
	"bytes"
	"cmp"
	"debug/dwarf"
	"debug/elf"

	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"iter"

	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/ianlancetaylor/demangle"
)

// Binary is a read-only executable. After Open or Parse, callers may use
// it concurrently until Close. Treat exported fields, returned pointers
// and slices as read-only.
type Binary struct {
	Arch string // GOARCH name or an additional target such as avr, riscv32 or xtensa
	// Funcs are the functions inside the text section, sorted by
	// address, then name. Names are not unique: a Go ABI wrapper shares
	// the name of the function it wraps.
	Funcs []Func
	// NoLayout reports that function addresses are deterministic
	// pseudo-addresses (file offsets in a Go compile archive) rather
	// than a memory layout: gaps between functions are not padding.
	NoLayout bool

	// texts are the executable sections, sorted by address: .text and
	// whatever else the linker put code in (.init, .plt, __stubs).
	texts []textSection
	// textAddr is where the .text section starts: what a Go 1.18+
	// pclntab's function entries are relative to.
	textAddr uint64
	// byteOrder of instruction words; only ppc64 has a big-endian variant.
	byteOrder binary.ByteOrder
	// syms are all symbols sorted by address, used to resolve addresses to names.
	syms []sym
	// ranges are the inclusive virtual address ranges of the
	// binary's loadable sections, used to recognize address-valued
	// immediates.
	ranges [][2]uint64
	pcln   *pclntab
	// dwarf opens the debug info, and lines is the line table indexed
	// from it on first use. It is only consulted when there is no
	// pclntab (binaries from clang, gcc and anything else that isn't
	// Go), so a Go binary never pays for the DWARF it also carries.
	dwarf     func() (*dwarf.Data, error)
	lines     *lines
	linesOnce sync.Once
	// ARM ELF sections without mapping symbols fall back to the
	// Thumb bit in function symbols.
	arm32 *armRegions
	// xtensaLiterals are the addresses L32R instructions load from: the
	// literal pools that share .text with the code, found by a pass over
	// every function. Computed on first use.
	xtensaLiterals     map[uint64]bool
	xtensaLiteralsOnce sync.Once

	byName     map[string]int
	byNameOnce sync.Once

	// wasm holds the core modules of a wasm file; nil otherwise.
	wasm []*wasmModule

	machCPU      uint32
	machUUID     []byte
	closeMu      sync.Mutex
	closeMapping func() error
	closed       atomic.Bool
}

// Func is a single function inside a binary.
type Func struct {
	Name string
	Addr uint64
	Size uint64

	bin *Binary
	// code is the body for formats whose code is not address-sliced
	// from a text section (wasm, Go archives); nil otherwise.
	code []byte
	wasm *wasmModule
}

// Code returns the machine code of the function, or nil when it lies
// outside every text section or the binary is closed. The slice aliases
// the file mapping: it must not be modified, and it is invalid after Close.
func (f *Func) Code() []byte {
	if f.bin != nil && f.bin.closed.Load() {
		return nil
	}
	if f.code != nil {
		return slices.Clip(f.code)
	}
	sec := f.bin.textAt(f.Addr)
	if sec == nil {
		return nil
	}
	return sectionSlice(sec.data, f.Addr-sec.addr, f.Size)
}

// textSection is one executable section, a slice of the mapping.
type textSection struct {
	addr uint64
	data []byte
}

// addText records an executable section.
func (b *Binary) addText(addr uint64, data []byte) {
	if len(data) == 0 {
		return
	}
	if uint64(len(data)-1) > ^addr {
		data = data[:^addr+1]
	}
	b.texts = append(b.texts, textSection{addr: addr, data: data})
}

func (b *Binary) sortText() {
	slices.SortFunc(b.texts, func(x, y textSection) int { return cmp.Compare(x.addr, y.addr) })
}

// textAt returns the text section containing addr, or nil.
func (b *Binary) textAt(addr uint64) *textSection {
	i, _ := slices.BinarySearchFunc(b.texts, addr, func(s textSection, a uint64) int {
		if s.addr > a {
			return 1
		}
		return -1
	})
	if i > 0 && addr-b.texts[i-1].addr < uint64(len(b.texts[i-1].data)) {
		return &b.texts[i-1]
	}
	return nil
}

// ErrClosed is returned by Disassemble after Close.
var ErrClosed = errors.New("objfile: binary is closed")

// Close releases the file mapping. Finish all reads, including uses of
// Code slices, before calling Close. Afterwards Disassemble returns
// ErrClosed, and Code, PCToLine and FuncFile return zero values.
// Concurrent Close calls are safe. A failed unmap may be retried.
func (b *Binary) Close() error {
	b.closeMu.Lock()
	defer b.closeMu.Unlock()
	b.closed.Store(true)
	if b.closeMapping == nil {
		return nil
	}
	if err := b.closeMapping(); err != nil {
		return err
	}
	b.closeMapping = nil
	return nil
}

// Func returns the function called name, or nil. When several share
// the name it returns the lowest-addressed one.
func (b *Binary) Func(name string) *Func {
	b.byNameOnce.Do(func() {
		b.byName = make(map[string]int, len(b.Funcs))
		for i, fn := range b.Funcs {
			if _, ok := b.byName[fn.Name]; !ok {
				b.byName[fn.Name] = i
			}
		}
	})
	if i, ok := b.byName[name]; ok {
		return &b.Funcs[i]
	}
	return nil
}

// PCToLine maps a pc to its source location using the Go pclntab, or
// DWARF when there is none; zero values when unknown.
func (b *Binary) PCToLine(pc uint64) (file string, line int) {
	if b.closed.Load() {
		return "", 0
	}
	if b.wasm != nil {
		m, local := b.wasmAddress(pc)
		if m == nil {
			return "", 0
		}
		return m.pcToLine(local)
	}
	if b.pcln == nil {
		return b.lineTable().At(pc)
	}
	file, line = b.pcln.pcToLine(pc)
	if line < 0 {
		return "", 0
	}
	return file, line
}

// FuncFile returns the file a function starting at addr was written in,
// from the debug info; empty when it isn't recorded.
func (b *Binary) FuncFile(addr uint64) string {
	if b.closed.Load() {
		return ""
	}
	if b.wasm != nil {
		m, index := b.wasmAddress(addr)
		if m == nil {
			return ""
		}
		return m.funcFile(index)
	}
	if b.pcln != nil {
		// A Go function's entry instruction is on its declaration
		// line; inlined bodies never own the entry.
		if i := b.pcln.find(addr); i < 0 || b.pcln.entry(i) != addr {
			return ""
		}
		file, _ := b.pcln.pcToLine(addr)
		return file
	}
	return b.lineTable().DeclFile(addr)
}

// lineTable indexes the DWARF on first use; nil when there is none.
func (b *Binary) lineTable() *lines {
	b.linesOnce.Do(func() {
		if b.dwarf == nil {
			return
		}
		data, err := b.dwarf()
		if err != nil {
			return
		}
		b.lines = linesFromDWARF(data, 0)
	})
	return b.lines
}

// Contains reports whether addr falls inside any loadable section of
// the binary.
func (b *Binary) Contains(addr uint64) bool {
	for _, r := range b.ranges {
		if r[0] <= addr && addr <= r[1] {
			return true
		}
	}
	return false
}

// Lookup resolves addr to the name and base of the symbol containing
// it, text or data, matching the contract of the x/arch GoSyntax symname
// functions.
func (b *Binary) Lookup(addr uint64) (name string, base uint64) {
	if b.wasm != nil {
		m, index := b.wasmAddress(addr)
		if m == nil {
			return "", 0
		}
		return m.lookup(index)
	}
	if s, ok := b.symAt(addr, symAny); ok {
		return s.name, s.addr
	}
	return "", 0
}

// DataSym resolves addr to the name, base address, and size of the data
// symbol containing it, or zero values when unknown.
func (b *Binary) DataSym(addr uint64) (name string, base, size uint64) {
	if s, ok := b.symAt(addr, symData); ok {
		return s.name, s.addr, s.size
	}
	return "", 0, 0
}

// symAt finds the symbol of the given kind containing addr: the last
// symbol at or before addr, skipping over other kinds so a data symbol
// between two functions does not hide the function before it.
func (b *Binary) symAt(addr uint64, kind symKind) (sym, bool) {
	i, _ := slices.BinarySearchFunc(b.syms, addr, func(s sym, a uint64) int {
		if s.addr > a {
			return 1
		}
		return -1
	})
	for i--; i >= 0; i-- {
		s := &b.syms[i]
		if s.last[kind] < addr {
			break
		}
		if (kind == symAny || s.kind == kind) && addr-s.addr < s.size {
			return *s, true
		}
	}
	return sym{}, false
}

type symKind uint8

const (
	symAny symKind = iota
	symData
	symText
)

type sym struct {
	name string
	addr uint64
	size uint64 // zero when the format does not record sizes (Mach-O, PE)
	kind symKind
	last [2]uint64 // furthest address through this entry, for all symbols and data only
}

// Open maps the binary at path and parses it, detecting ELF, Mach-O,
// PE, WebAssembly and Go compile archives from the magic bytes.
// Keep the opened file intact until Close. Truncating a mapped file can
// crash the process. Replace it atomically or use Parse on a private copy.
func Open(path string) (*Binary, error) {
	data, closeMapping, err := mmapFile(path)
	if err != nil {
		return nil, err
	}
	bin, err := Parse(data)
	if err != nil {
		err = errors.Join(err, closeMapping())
		return nil, fmt.Errorf("%q: %w", path, err)
	}
	bin.closeMapping = closeMapping
	if bin.machCPU != 0 && bin.pcln == nil && bin.dwarf == nil {
		bin.loadCompanionDWARF(path)
	}
	return bin, nil
}

// Parse reads a binary held in memory. The Binary aliases data, which
// must not change while it is in use; Close does nothing.
func Parse(data []byte) (*Binary, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("too short to be a binary")
	}
	var bin *Binary
	var err error
	switch magic := string(data[:4]); {
	case magic == elf.ELFMAG:
		bin, err = openELF(bytes.NewReader(data), data)
	case magic == "\xcf\xfa\xed\xfe" || magic == "\xfe\xed\xfa\xcf":
		bin, err = openMachO(data)
	case magic[0] == 'M' && magic[1] == 'Z':
		bin, err = openPE(bytes.NewReader(data), data)
	case magic == "\x00asm":
		bin, err = openWasm(data)
	case bytes.HasPrefix(data, []byte("!<arch>\n")):
		bin, err = openGoArchive(data)
	default:
		err = fmt.Errorf("unsupported binary format")
	}
	if err != nil {
		return nil, err
	}
	bin.finish()
	return bin, nil
}

// sectionSlice returns data[off:off+size], or nil when the range is
// invalid; overflow-safe for corrupt headers near 2^64.
func sectionSlice(data []byte, off, size uint64) []byte {
	if off > uint64(len(data)) || size > uint64(len(data))-off {
		return nil
	}
	return data[off : off+size : off+size]
}

// sectionMarkers are linker boundary symbols; they are not functions or
// variables and would shadow the real symbol at the same address.
var sectionMarkers = map[string]bool{
	"runtime.text": true, "text": true, "_text": true,
	"runtime.etext": true, "etext": true, "_etext": true,
	"runtime.rodata": true, "runtime.erodata": true,
	"runtime.types": true, "runtime.etypes": true,
	"runtime.data": true, "runtime.edata": true, "_data": true, "_edata": true,
	"runtime.bss": true, "runtime.ebss": true, "_bss": true, "_ebss": true,
	"runtime.noptrdata": true, "runtime.enoptrdata": true,
	"runtime.noptrbss": true, "runtime.enoptrbss": true,
	"runtime.end": true, "_end": true, "end": true,
}

func (b *Binary) addSym(name string, addr, size uint64, kind symKind) {
	if name == "" {
		return
	}
	if name == "runtime.text" && b.textAt(addr) != nil {
		b.textAddr = addr
	}
	if sectionMarkers[name] {
		if strings.HasPrefix(name, "runtime.") {
			return
		}
		if size == 0 {
			for _, r := range b.ranges {
				if addr == r[0] || addr-1 == r[1] && addr != 0 {
					return
				}
			}
		}
	}
	if n, ok := strings.CutPrefix(name, "runtime.text."); ok {
		if _, err := strconv.ParseUint(n, 10, 64); err == nil {
			return
		}
	}
	b.syms = append(b.syms, sym{name: Demangle(name), addr: addr, size: size, kind: kind})
}

// addRange records a loadable section's virtual address range. An end
// that would wrap past 2^64 is clamped to the top of the address space
// so Contains stays correct for corrupt section headers.
func (b *Binary) addRange(addr, size uint64) {
	if size == 0 {
		return
	}
	b.ranges = append(b.ranges, [2]uint64{addr, addr + min(size-1, ^addr)})
}

// Demangle decodes Itanium C++ and Rust names when recognized.
// MSVC names pass through unchanged. Results can be ambiguous, for
// example when a legacy Rust symbol loses its hash suffix.
func Demangle(name string) string {
	return demangle.Filter(name)
}

// loadPclntab parses a Go runtime pclntab; it gives exact function
// ranges even for stripped binaries. Best-effort: on failure the
// symbol-table functions remain.
func (b *Binary) loadPclntab(pclntab, textMap []byte) {
	for data := range pclntabCandidates(pclntab) {
		if t, err := parsePclntab(data, b.textAddr); err == nil && t.nfunc > 0 && b.textAt(t.entry(0)) != nil {
			t.relocateText(textMap)
			b.pcln = t
			return
		}
	}
}

// findWasmLineTable scans a reconstructed linear-memory image for a Go
// pclntab and returns a table addressed by wasm PCs, or nil when there
// is no usable table. pcs are the (start, size) ranges of the PC
// constants the module's code materializes (return addresses, function
// values), in the linker's own encoding.
//
// On GOARCH=wasm a PC is the function index plus wasmPCBase, shifted
// left 16, with the resume-point block in the low bits. That is the PC
// the compiler's line deltas are relative to, but the table stores
// function entries unshifted, so the table would place every block
// after the first inside the following function. Scaling the stored
// entries, and only those, puts them back in PC space, leaving the
// deltas to count blocks. Go 1.28 encodes a PC as 1<<63 plus the
// function index from zero, shifted left 16.
//
// On GOARCH=wasm32 (4-byte pointers) each function owns a run of
// logical PCs starting at its entry, one per resume point, so the
// table is usable as stored.
func findWasmLineTable(image []byte, bodies int) (t *pclntab, pcs [][2]uint64) {
	if bodies == 0 {
		return nil, nil
	}
	for tab := range pclntabCandidates(image) {
		t, err := parsePclntab(tab, 0)
		if err != nil || t.nfunc != bodies || t.ver < 118 || t.order != binary.LittleEndian || !wasmFuncsValid(t) {
			continue
		}
		switch {
		case t.ptrsize == 4 && wasm32EntriesValid(t):
			return t, wasm32PCs(image, t)
		case t.ptrsize == 8 && bodies < 1<<16-wasmPCBase:
			if base, ok := scaleWasmEntries(t); ok {
				start := uint64(wasmPCBase) << 16
				if base == 0 {
					start = 1 << 63
				}
				return t, [][2]uint64{{start, uint64(bodies) << 16}}
			}
		}
	}
	return nil, nil
}

// wasm32PCs returns the ranges of wasm32 PC constants: logical PCs from
// the text start, and the 8-byte continuations that pair a PC with its
// function's 1-based table handle in the high word. The continuations
// are covered as one range, which also spans values whose low word lies
// outside the text; per-handle ranges would make Contains linear in the
// function count.
func wasm32PCs(image []byte, t *pclntab) [][2]uint64 {
	text, ok := wasm32TextStart(image, t)
	if !ok {
		return nil
	}
	span := t.entry(t.nfunc)
	return [][2]uint64{
		{text, span},
		{1<<32 | text, uint64(t.nfunc-1)<<32 + span},
	}
}

// wasm32TextStart finds the absolute PC of the first function. The
// pclntab stores entries relative to a text start it leaves zero, but
// the linker's runtime.wasmFuncEntry table holds a zero for the nil
// handle followed by every absolute entry PC in pclntab order.
func wasm32TextStart(image []byte, t *pclntab) (uint64, bool) {
	n := t.nfunc + 1
	word := func(p, k int) uint64 { return uint64(binary.LittleEndian.Uint32(image[p+4*k:])) }
	for p := 0; p+4*n <= len(image); p += 4 {
		if word(p, 0) != 0 || word(p, 1) < t.entry(0) {
			continue
		}
		text := word(p, 1) - t.entry(0)
		if text+t.entry(t.nfunc) > 1<<32 {
			continue
		}
		k := 1
		for k < n && word(p, k) == text+t.entry(k-1) {
			k++
		}
		if k == n {
			return text, true
		}
	}
	return 0, false
}

// wasmFuncsValid verifies that each _func lies inside funcdata and
// records its own entry. The line reader needs the entry and eight
// more uint32 fields through cuOffset.
func wasmFuncsValid(t *pclntab) bool {
	for i := range t.nfunc {
		off := t.field(t.functab[8*i+4:])
		if off < uint64(len(t.functab)) || off+9*4 > uint64(len(t.funcdata)) {
			return false
		}
		if t.field(t.fn(i)) != t.rawEntry(i) {
			return false
		}
	}
	return true
}

// wasm32EntriesValid checks that the entries ascend, so each function
// owns the PCs up to the next entry.
func wasm32EntriesValid(t *pclntab) bool {
	for i := range t.nfunc {
		if t.entry(i) >= t.entry(i+1) {
			return false
		}
	}
	return true
}

// scaleWasmEntries shifts the Go 1.18+ uint32 entries of a GOARCH=wasm
// table into PC space and returns the stored base. Go 1.28 numbers
// functions from zero; earlier releases from wasmPCBase. Either way the
// result uses wasmPCBase. Verify the entire layout before writing into
// the image. An invalid candidate can overlap the real table later in
// memory.
func scaleWasmEntries(t *pclntab) (base uint64, ok bool) {
	base = t.entry(0)
	if base != 0 && base != wasmPCBase {
		return 0, false
	}
	for i := range t.nfunc + 1 {
		if t.entry(i) != base+uint64(i) {
			return 0, false
		}
	}
	for i := range t.nfunc {
		pc := uint32(wasmPCBase+i) << 16
		t.order.PutUint32(t.functab[8*i:], pc)
		t.order.PutUint32(t.fn(i), pc)
	}
	t.order.PutUint32(t.functab[8*t.nfunc:], uint32(wasmPCBase+t.nfunc)<<16)
	return base, true
}

// finish sorts symbols, drops duplicates, infers missing sizes up to the
// next symbol or section end, and collects the functions: pclntab
// entries give exact ranges even when the binary is stripped, the
// symbol table supplies the rest.
func (b *Binary) finish() {
	if b.pcln != nil {
		b.syms = slices.Grow(b.syms, b.pcln.nfunc)
		b.pcln.funcs(func(name string, entry, end uint64) bool {
			b.addSym(name, entry, end-entry, symText)
			return true
		})
	}
	// Reject incomplete bodies before choosing the largest alias.
	b.syms = slices.DeleteFunc(b.syms, func(s sym) bool {
		if b.NoLayout || s.kind != symText {
			return false
		}
		sec := b.textAt(s.addr)
		return sec == nil || s.size > uint64(len(sec.data))-(s.addr-sec.addr)
	})
	// The last symbol at or before an address wins a lookup; ties are
	// broken by name so aliases (f and f.abi0) resolve the same way in
	// every binary. A function known to both the symbol table and the
	// pclntab keeps the larger extent, the pclntab's: it runs to the
	// next function, covering the alignment padding.
	slices.SortFunc(b.syms, func(x, y sym) int {
		return cmp.Or(cmp.Compare(x.addr, y.addr), cmp.Compare(x.name, y.name), cmp.Compare(x.kind, y.kind), cmp.Compare(y.size, x.size))
	})
	b.syms = slices.CompactFunc(b.syms, func(x, y sym) bool {
		return x.addr == y.addr && x.name == y.name && x.kind == y.kind
	})
	// Walk equal-address groups together so even large alias sets
	// have just one next address per kind.
	var next [3]uint64
	ntext := 0
	for end := len(b.syms); end > 0; {
		start := end - 1
		addr := b.syms[start].addr
		for start > 0 && b.syms[start-1].addr == addr {
			start--
		}
		group := b.syms[start:end]
		for i := range group {
			s := &group[i]
			if s.kind == symText {
				ntext++
			}
			if s.size != 0 {
				continue
			}
			if s.kind == symText {
				sec := b.textAt(addr)
				s.size = uint64(len(sec.data)) - (addr - sec.addr)
			} else {
				for _, r := range b.ranges {
					if r[0] <= addr && addr <= r[1] {
						s.size = r[1] - addr + 1
						break
					}
				}
			}
			if limit := next[s.kind]; limit > addr {
				s.size = min(s.size, limit-addr)
			}
		}
		for _, s := range group {
			next[s.kind] = addr
		}
		end = start
	}
	var last [2]uint64
	for i := range b.syms {
		s := &b.syms[i]
		if s.size > 0 {
			end := s.addr + min(s.size-1, ^s.addr)
			last[symAny] = max(last[symAny], end)
			if s.kind == symData {
				last[symData] = max(last[symData], end)
			}
		}
		s.last = last
	}

	if b.texts == nil {
		// Formats without a text section (wasm, Go archives) collect
		// their functions while loading.
		slices.SortFunc(b.Funcs, func(x, y Func) int {
			return cmp.Or(cmp.Compare(x.Addr, y.Addr), cmp.Compare(x.Name, y.Name))
		})
		return
	}
	b.Funcs = make([]Func, 0, ntext)
	for _, s := range b.syms {
		if s.kind == symText {
			b.Funcs = append(b.Funcs, Func{Name: s.name, Addr: s.addr, Size: s.size, bin: b})
		}
	}
}

// pclntabCandidates includes both byte orders. Keep scanning after
// plausible headers because unrelated data can contain the same magic.
func pclntabCandidates(data []byte) iter.Seq[[]byte] {
	return func(yield func([]byte) bool) {
		for _, magic := range []uint32{0xfffffff1, 0xfffffff0, 0xfffffffa} {
			for _, ord := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
				var header [6]byte
				ord.PutUint32(header[:], magic)
				for rest := data; len(rest) >= 8; {
					i := bytes.Index(rest, header[:])
					if i < 0 || len(rest)-i < 8 {
						break
					}
					candidate := rest[i:]
					q, p := candidate[6], candidate[7]
					if (q == 1 || q == 2 || q == 4) && (p == 4 || p == 8) && !yield(candidate) {
						return
					}
					rest = candidate[6:]
				}
			}
		}
	}
}

// elfSym is one symbol table entry.
type elfSym struct {
	name  string
	value uint64
	size  uint64
	info  uint8
	shndx elf.SectionIndex
}

// elfSymbols prefers the full table and falls back to dynamic exports.
func elfSymbols(ef *elf.File, data []byte, f func(elfSym)) error {
	symtab := ef.SectionByType(elf.SHT_SYMTAB)
	if symtab == nil {
		symtab = ef.SectionByType(elf.SHT_DYNSYM)
	}
	if symtab == nil {
		return nil
	}
	if symtab.Link == 0 || uint64(symtab.Link) >= uint64(len(ef.Sections)) || ef.Sections[symtab.Link].Type != elf.SHT_STRTAB {
		return fmt.Errorf("bad symtab link")
	}
	strtab := ef.Sections[symtab.Link]
	if symtab.Flags&elf.SHF_COMPRESSED != 0 || strtab.Flags&elf.SHF_COMPRESSED != 0 {
		return fmt.Errorf("compressed symbol table")
	}
	entries := sectionSlice(data, symtab.Offset, symtab.FileSize)
	strs := sectionSlice(data, strtab.Offset, strtab.FileSize)
	if entries == nil || strs == nil {
		return fmt.Errorf("unreadable symbol table")
	}
	ord := ef.ByteOrder
	entrySize := 16
	if ef.Class == elf.ELFCLASS64 {
		entrySize = 24
	}
	if symtab.Entsize != uint64(entrySize) || len(entries) < entrySize || len(entries)%entrySize != 0 {
		return fmt.Errorf("invalid symbol table size or stride")
	}
	// The first entry is the reserved null symbol.
	for off := entrySize; off+entrySize <= len(entries); off += entrySize {
		e := entries[off:]
		var s elfSym
		if ef.Class == elf.ELFCLASS64 {
			s = elfSym{
				name:  cstring(strs, ord.Uint32(e)),
				info:  e[4],
				shndx: elf.SectionIndex(ord.Uint16(e[6:])),
				value: ord.Uint64(e[8:]),
				size:  ord.Uint64(e[16:]),
			}
		} else {
			s = elfSym{
				name:  cstring(strs, ord.Uint32(e)),
				value: uint64(ord.Uint32(e[4:])),
				size:  uint64(ord.Uint32(e[8:])),
				info:  e[12],
				shndx: elf.SectionIndex(ord.Uint16(e[14:])),
			}
		}
		f(s)
	}
	return nil
}

// elfSection returns a section's file-backed contents as a slice into
// the mapping, or nil when it is absent, compressed, or out of range.
func elfSection(ef *elf.File, data []byte, name string) []byte {
	return elfBytes(ef.Section(name), data)
}

func elfBytes(sec *elf.Section, data []byte) []byte {
	if sec == nil || sec.Type == elf.SHT_NOBITS || sec.Flags&elf.SHF_COMPRESSED != 0 {
		return nil
	}
	return sectionSlice(data, sec.Offset, sec.FileSize)
}

// elfDWARF builds the DWARF reader over the mapping without copying the
// debug sections. Compressed sections (SHF_COMPRESSED or .zdebug_*) fall
// back to debug/elf, which decompresses into memory.
func elfDWARF(ef *elf.File, data []byte) (*dwarf.Data, error) {
	for _, sec := range ef.Sections {
		if strings.HasPrefix(sec.Name, ".zdebug_") || (strings.HasPrefix(sec.Name, ".debug_") && sec.Flags&elf.SHF_COMPRESSED != 0) {
			return ef.DWARF()
		}
	}
	get := func(name string) []byte { return elfSection(ef, data, ".debug_"+name) }
	if get("info") == nil {
		return nil, fmt.Errorf("no DWARF")
	}
	d, err := dwarf.New(get("abbrev"), get("aranges"), get("frame"), get("info"), get("line"), get("pubnames"), get("ranges"), get("str"))
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"addr", "line_str", "str_offsets", "rnglists", "loclists"} {
		if s := get(name); s != nil {
			if err := d.AddSection(".debug_"+name, s); err != nil {
				return nil, err
			}
		}
	}
	return d, nil
}

func openELF(r *bytes.Reader, data []byte) (*Binary, error) {
	ef, err := elf.NewFile(r)
	if err != nil {
		return nil, err
	}
	if ef.Type == elf.ET_REL {
		return nil, fmt.Errorf("relocatable ELF sections have no linked addresses")
	}
	flags := ef.ByteOrder.Uint32(data[36:])
	if ef.Class == elf.ELFCLASS64 {
		flags = ef.ByteOrder.Uint32(data[48:])
	}
	bin := &Binary{byteOrder: binary.LittleEndian}
	switch ef.Machine {
	case elf.EM_X86_64:
		bin.Arch = "amd64"
	case elf.EM_AARCH64:
		bin.Arch = "arm64"
	case elf.EM_386:
		bin.Arch = "386"
	case elf.EM_ARM:
		const be8 = 0x00800000
		if ef.ByteOrder == binary.BigEndian && flags&be8 == 0 {
			return nil, fmt.Errorf("unsupported BE32 ARM instructions")
		}
		bin.Arch = "arm"
	case elf.EM_S390:
		bin.Arch = "s390x"
	case elf.EM_PPC64:
		bin.Arch = "ppc64le"
		if ef.ByteOrder == binary.BigEndian {
			bin.Arch, bin.byteOrder = "ppc64", binary.BigEndian
		}
	case elf.EM_RISCV:
		// RV32 compressed instructions need architecture-specific decoding.
		bin.Arch = "riscv64"
		if ef.Class == elf.ELFCLASS32 {
			bin.Arch = "riscv32"
		}
	case elf.EM_LOONGARCH:
		bin.Arch = "loong64"
	case elf.EM_AVR:
		if flags&0x7f == 100 {
			return nil, fmt.Errorf("unsupported reduced-core AVR instruction set")
		}
		bin.Arch = "avr"
	case elf.EM_XTENSA:
		if ef.ByteOrder == binary.BigEndian {
			return nil, fmt.Errorf("unsupported big-endian Xtensa instructions")
		}
		bin.Arch = "xtensa"
	default:
		return nil, fmt.Errorf("unsupported ELF machine %v", ef.Machine)
	}
	if ef.Class != elf.ELFCLASS64 && bin.Arch != "386" && bin.Arch != "arm" && bin.Arch != "riscv32" && bin.Arch != "avr" && bin.Arch != "xtensa" {
		return nil, fmt.Errorf("unsupported 32-bit ELF for %s", bin.Arch)
	}

	var haveText bool
	for _, sec := range ef.Sections {
		if sec.Flags&elf.SHF_ALLOC == 0 {
			continue
		}
		bin.addRange(sec.Addr, sec.Size)
		if sec.Flags&elf.SHF_EXECINSTR != 0 && sec.Type == elf.SHT_PROGBITS {
			code := elfBytes(sec, data)
			if uint64(len(code)) != sec.Size {
				return nil, fmt.Errorf("unreadable ELF code section %q", sec.Name)
			}
			bin.addText(sec.Addr, code)
			if sec.Name == ".text" && !haveText {
				haveText = true
				bin.textAddr = sec.Addr
			}
		}
	}
	if bin.texts == nil {
		return nil, fmt.Errorf("no executable section")
	}

	bin.sortText()
	var textMap []byte
	var arm32 armRegionsBuilder
	err = elfSymbols(ef, data, func(s elfSym) {
		if s.shndx == elf.SHN_UNDEF || s.shndx >= elf.SHN_LORESERVE || int(s.shndx) >= len(ef.Sections) {
			return
		}
		sec := ef.Sections[s.shndx]
		addr := s.value
		if bin.Arch == "arm" && elf.ST_TYPE(s.info) == elf.STT_FUNC {
			addr &^= 1
		}
		if sec.Flags&elf.SHF_ALLOC == 0 || addr < sec.Addr || addr-sec.Addr >= sec.Size || s.size > sec.Size-(addr-sec.Addr) {
			return
		}
		if s.name == "runtime.text" && sec.Flags&elf.SHF_EXECINSTR != 0 {
			bin.textAddr = addr
		}

		if s.name == "runtime.textsectionmap" {
			raw := elfBytes(sec, data)
			off := addr - sec.Addr
			if off < uint64(len(raw)) {
				textMap = raw[off:]
				if s.size > 0 {
					textMap = sectionSlice(textMap, 0, s.size)
				}
			}
		}
		switch elf.ST_TYPE(s.info) {
		case elf.STT_FUNC:
			if sec.Flags&elf.SHF_EXECINSTR == 0 {
				return
			}
			if bin.Arch == "arm" {
				arm32.addFunc(s.value)
			}
			bin.addSym(s.name, addr, s.size, symText)
		case elf.STT_OBJECT:
			bin.addSym(s.name, s.value, s.size, symData)
		case elf.STT_NOTYPE:
			if bin.Arch == "arm" && sec.Flags&elf.SHF_EXECINSTR != 0 {
				arm32.addMapping(s.name, s.value)
			}
		}
	})
	if err != nil {
		return nil, fmt.Errorf("reading symbols: %w", err)
	}
	if bin.Arch == "arm" {
		bin.arm32 = arm32.regions()
	}

	if bin.Arch == "xtensa" {
		bin.loadXtensaProps(elfSection(ef, data, ".xt.prop"))
	}
	bin.dwarf = func() (*dwarf.Data, error) { return elfDWARF(ef, data) }
	if tab := elfSection(ef, data, ".gopclntab"); tab != nil {
		bin.loadPclntab(tab, textMap)
	}
	if bin.pcln == nil {
		// The system linker (cgo, external linking) emits no dedicated
		// section; the pclntab lands inside another data section,
		// commonly .data.rel.ro. Scan them all.
		for _, sec := range ef.Sections {
			if sec.Type == elf.SHT_PROGBITS && sec.Flags&elf.SHF_ALLOC != 0 && sec.Flags&elf.SHF_EXECINSTR == 0 {
				bin.loadPclntab(elfBytes(sec, data), textMap)
				if bin.pcln != nil {
					break
				}
			}
		}
	}
	return bin, nil
}

func openPE(r *bytes.Reader, data []byte) (*Binary, error) {
	pf, err := pe.NewFile(r)
	if err != nil {
		return nil, err
	}
	bin := &Binary{byteOrder: binary.LittleEndian}
	switch pf.Machine {
	case pe.IMAGE_FILE_MACHINE_AMD64:
		bin.Arch = "amd64"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		bin.Arch = "arm64"
	case pe.IMAGE_FILE_MACHINE_I386:
		bin.Arch = "386"
	default:
		return nil, fmt.Errorf("unsupported PE machine %#x", pf.Machine)
	}

	var imageBase uint64
	switch hdr := pf.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		imageBase = hdr.ImageBase
	case *pe.OptionalHeader32:
		imageBase = uint64(hdr.ImageBase)
	default:
		return nil, fmt.Errorf("missing PE optional header")
	}

	for _, sec := range pf.Sections {
		if imageBase > ^uint64(sec.VirtualAddress) {
			return nil, fmt.Errorf("overflowing PE section %q", sec.Name)
		}
		bin.addRange(imageBase+uint64(sec.VirtualAddress), uint64(sec.VirtualSize))
		if sec.Characteristics&pe.IMAGE_SCN_MEM_EXECUTE != 0 {
			// The on-disk section can be padded past its virtual size.
			code := sectionSlice(data, uint64(sec.Offset), uint64(sec.Size))
			if code == nil && sec.Size != 0 {
				return nil, fmt.Errorf("truncated PE code section %q", sec.Name)
			}
			bin.addText(imageBase+uint64(sec.VirtualAddress), code[:min(sec.Size, sec.VirtualSize)])
			if sec.Name == ".text" {
				bin.textAddr = imageBase + uint64(sec.VirtualAddress)
			}
		}
	}
	if bin.texts == nil {
		return nil, fmt.Errorf("no executable section")
	}

	bin.sortText()
	var textMap []byte
	// COFF symbol values are offsets within their 1-based section.
	for _, s := range pf.Symbols {
		if s.SectionNumber <= 0 || int(s.SectionNumber) > len(pf.Sections) {
			continue
		}
		sec := pf.Sections[s.SectionNumber-1]
		if s.Value >= sec.VirtualSize || imageBase+uint64(sec.VirtualAddress) > ^uint64(s.Value) {
			continue
		}
		addr := imageBase + uint64(sec.VirtualAddress) + uint64(s.Value)
		kind := symData
		if sec.Characteristics&pe.IMAGE_SCN_MEM_EXECUTE != 0 {
			if !coffFunction(s, sec.Name) {
				continue
			}
			kind = symText
		}
		if s.Name == "runtime.textsectionmap" && s.Value < sec.Size {
			textMap = sectionSlice(data, uint64(sec.Offset)+uint64(s.Value), uint64(sec.Size-s.Value))
		}
		bin.addSym(s.Name, addr, 0, kind)
	}

	bin.dwarf = pf.DWARF
	// PE has no pclntab section; scan the data sections for its header.
	for _, name := range []string{".rdata", ".data"} {
		if sec := pf.Section(name); sec != nil {
			raw := sectionSlice(data, uint64(sec.Offset), min(uint64(sec.Size), uint64(sec.VirtualSize)))
			bin.loadPclntab(raw, textMap)
			if bin.pcln != nil {
				break
			}
		}
	}
	return bin, nil
}

// COFF also puts section definitions, labels and data in code sections.
// Keep untyped assembly symbols unless they identify a section or label.
func coffFunction(s *pe.Symbol, section string) bool {
	const (
		static   = 3
		label    = 6
		function = 0x20
	)
	if s.StorageClass == label || s.StorageClass == static && s.Name == section {
		return false
	}
	if s.Type != 0 {
		return s.Type&0x30 == function
	}
	return !strings.HasPrefix(s.Name, ".L") && !strings.HasPrefix(s.Name, "$LN")
}
