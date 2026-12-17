package objfile

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
	"sync"
)

// pclntab reads the Go runtime's function table in place: the functab
// gives every function's entry and name, and per-function pc-value
// tables give the file and line at a pc. Opening validates the function
// records and builds a symbol per function. Go 1.16 and later layouts
// are decoded as in debug/gosym (0xfffffffa, 0xfffffff0, 0xfffffff1).
type pclntab struct {
	order     binary.ByteOrder
	ver       int // 116, 118 or 120
	quantum   uint64
	ptrsize   int
	nfunc     int
	textStart uint64
	sections  []goTextSection

	funcnametab, cutab, filetab, pctab, funcdata, functab []byte

	mu     sync.Mutex
	values map[uint32]*pcTable
	files  map[uint32]string
}

// parsePclntab reads the header; textAddr is where the text section
// is loaded, which the table's own value may not reflect before
// relocation. nil when data is not a table this understands.
func parsePclntab(data []byte, textAddr uint64) (*pclntab, error) {
	if len(data) < 16 || data[4] != 0 || data[5] != 0 {
		return nil, fmt.Errorf("not a pclntab")
	}
	t := &pclntab{quantum: uint64(data[6]), ptrsize: int(data[7]), textStart: textAddr}
	if (t.quantum != 1 && t.quantum != 2 && t.quantum != 4) || (t.ptrsize != 4 && t.ptrsize != 8) {
		return nil, fmt.Errorf("not a pclntab")
	}
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		switch order.Uint32(data) {
		case 0xfffffffa:
			t.order, t.ver = order, 116
		case 0xfffffff0:
			t.order, t.ver = order, 118
		case 0xfffffff1:
			t.order, t.ver = order, 120
		}
	}
	if t.order == nil {
		return nil, fmt.Errorf("unsupported pclntab version %#x", binary.LittleEndian.Uint32(data))
	}
	first := 2
	if t.ver >= 118 {
		first++ // word(2) is textStart, which may be unrelocated.
	}
	header := 8 + (first+5)*t.ptrsize
	if len(data) < header {
		return nil, fmt.Errorf("short pclntab header")
	}
	word := func(i int) uint64 { return t.word(data[8+i*t.ptrsize:]) }
	end := uint64(len(data))
	for i, tab := range []*[]byte{&t.funcdata, &t.pctab, &t.filetab, &t.cutab, &t.funcnametab} {
		start := word(first + 4 - i)
		if start < uint64(header) || start > end {
			return nil, fmt.Errorf("invalid pclntab offset %d", start)
		}
		*tab = data[start:end:end]
		end = start
	}

	// Each function needs two fields in functab and a _func record
	// through cuOffset. The final field marks the end of the text.
	n, size := word(0), t.fieldSize()
	if len(t.funcdata) < size || n > uint64((len(t.funcdata)-size)/(3*size+8*4)) {
		return nil, fmt.Errorf("invalid pclntab function count %d", n)
	}
	t.nfunc = int(n)
	length := (2*t.nfunc + 1) * size
	t.functab = t.funcdata[:length:length]
	if t.ver >= 118 && t.entry(t.nfunc) < textAddr {
		return nil, fmt.Errorf("pclntab text address overflow")
	}
	for i := range t.nfunc {
		off := t.field(t.functab[(2*i+1)*size:])
		if off < uint64(length) || off > uint64(len(t.funcdata)-size-8*4) || t.rawEntry(i) >= t.rawEntry(i+1) {
			return nil, fmt.Errorf("invalid pclntab function %d", i)
		}
	}
	return t, nil
}

func (t *pclntab) word(b []byte) uint64 {
	if t.ptrsize == 8 {
		return t.order.Uint64(b)
	}
	return uint64(t.order.Uint32(b))
}

// fieldSize is the size of a functab field and of a _func's entry.
func (t *pclntab) fieldSize() int {
	if t.ver >= 118 {
		return 4
	}
	return t.ptrsize
}

func (t *pclntab) field(b []byte) uint64 {
	if t.fieldSize() == 4 {
		return uint64(t.order.Uint32(b))
	}
	return t.order.Uint64(b)
}

type goTextSection struct {
	start, end, base uint64
}

// relocateText reads runtime.textsectionmap, a sequence of prelink
// ranges and their loaded addresses. Stop once all PCs are covered:
// some formats give only the start address of the symbol.
func (t *pclntab) relocateText(raw []byte) {
	if t == nil || t.ver < 118 || t.nfunc == 0 {
		return
	}
	var sections []goTextSection
	var prevEnd, loadedEnd uint64
	i := 0
	for len(raw) >= 3*t.ptrsize {
		start, end, base := t.word(raw), t.word(raw[t.ptrsize:]), t.word(raw[2*t.ptrsize:])
		if start < prevEnd || start >= end || base < loadedEnd || end-start > ^uint64(0)-base {
			return
		}
		if len(sections) == 0 && end >= t.rawEntry(t.nfunc) {
			return
		}
		if t.rawEntry(i) < start {
			return
		}
		for i < t.nfunc && t.rawEntry(i) < end {
			i++
		}
		if i == t.nfunc && t.rawEntry(i) > end {
			return
		}
		sections = append(sections, goTextSection{start, end, base})
		if i == t.nfunc {
			t.sections = sections
			return
		}
		prevEnd, loadedEnd = end, base+(end-start)
		raw = raw[3*t.ptrsize:]
	}
}

func (t *pclntab) section(pc uint64) goTextSection {
	i := sort.Search(len(t.sections), func(i int) bool { return t.sections[i].end > pc })
	// The final sentinel can coincide with the last section's end.
	return t.sections[min(i, len(t.sections)-1)]
}

func (t *pclntab) rawEntry(i int) uint64 {
	return t.field(t.functab[2*i*t.fieldSize():])
}

// entry returns the entry pc of function i; i == nfunc is the end of
// the text.
func (t *pclntab) entry(i int) uint64 {
	pc := t.rawEntry(i)
	if len(t.sections) > 0 {
		s := t.section(pc)
		return s.base + (pc - s.start)
	}
	if t.ver >= 118 {
		pc += t.textStart
	}
	return pc
}

// A gap introduced by relocation does not belong to the preceding function.
func (t *pclntab) end(i int) uint64 {
	if len(t.sections) > 0 {
		s := t.section(t.rawEntry(i))
		return s.base + (min(t.rawEntry(i+1), s.end) - s.start)
	}
	return t.entry(i + 1)
}

// fn returns the _func of function i.
func (t *pclntab) fn(i int) []byte {
	return t.funcdata[t.field(t.functab[(2*i+1)*t.fieldSize():]):]
}

// funcField returns the nth uint32 field of a _func after its entry:
// 1 nameOff, 5 pcfile, 6 pcln, 8 cuOffset.
func (t *pclntab) funcField(fn []byte, n int) uint32 {
	return t.order.Uint32(fn[t.fieldSize()+(n-1)*4:])
}

// cstring returns an owned copy of the NUL-terminated string at off.
func cstring(tab []byte, off uint32) string {
	if uint64(off) >= uint64(len(tab)) {
		return ""
	}
	start := int(off)
	end := bytes.IndexByte(tab[start:], 0)
	if end < 0 {
		return ""
	}
	return string(tab[start : start+end])
}

// funcs calls yield for every function with its name and pc range;
// yield returns false to stop.
func (t *pclntab) funcs(yield func(name string, entry, end uint64) bool) {
	for i := range t.nfunc {
		name := cstring(t.funcnametab, t.funcField(t.fn(i), 1))
		if !yield(name, t.entry(i), t.end(i)) {
			return
		}
	}
}

// find returns the index of the function containing pc, or -1.
func (t *pclntab) find(pc uint64) int {
	if t.nfunc == 0 || pc < t.entry(0) || pc >= t.entry(t.nfunc) {
		return -1
	}
	i := sort.Search(t.nfunc, func(i int) bool { return t.entry(i) > pc }) - 1
	if len(t.sections) > 0 && pc >= t.end(i) {
		return -1
	}
	return i
}

// pcToLine returns the file and line at pc; empty and zero outside any
// function, and a line of -1 inside a function past its tables (the
// alignment padding after the last instruction).
func (t *pclntab) pcToLine(pc uint64) (file string, line int) {
	i := t.find(pc)
	if i < 0 {
		return "", 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.values == nil {
		t.values = make(map[uint32]*pcTable)
		t.files = make(map[uint32]string)
	}
	fn, offset := t.fn(i), pc-t.entry(i)
	line = int(t.pcvalue(t.funcField(fn, 6), offset))
	if fno := t.pcvalue(t.funcField(fn, 5), offset); fno >= 0 {
		cu := t.funcField(fn, 8)
		index := uint64(cu) + uint64(fno)
		if cu != ^uint32(0) && index < uint64(len(t.cutab)/4) {
			if off := t.order.Uint32(t.cutab[index*4:]); off != ^uint32(0) {
				var ok bool
				if file, ok = t.files[off]; !ok {
					file = cstring(t.filetab, off)
					t.files[off] = file
				}
			}
		}
	}
	return file, line
}

type pcTable struct {
	remaining []byte
	values    []pcValue
}

type pcValue struct {
	end   uint64
	value int32
}

// Functions can share a pc-value table. Index it once by offsets
// relative to the function entry, independent of the loaded address.
func (t *pclntab) pcvalue(off uint32, target uint64) int32 {
	if off == 0 || uint64(off) >= uint64(len(t.pctab)) {
		return -1
	}
	tab := t.values[off]
	if tab == nil {
		tab = &pcTable{remaining: t.pctab[off:]}
		t.values[off] = tab
	}
	tab.decodeThrough(target, t.quantum)
	values := tab.values
	i := sort.Search(len(values), func(i int) bool { return target < values[i].end })
	if i == len(values) {
		return -1
	}
	return values[i].value
}

// The table pairs zigzag value deltas and PC deltas in quantum units.
func (tab *pcTable) decodeThrough(target, quantum uint64) {
	last := pcValue{value: -1}
	if n := len(tab.values); n > 0 {
		last = tab.values[n-1]
	}
	for target >= last.end && len(tab.remaining) > 0 {
		v, ok := readvarint(&tab.remaining)
		if !ok || (v == 0 && len(tab.values) > 0) {
			tab.remaining = nil
			return
		}
		delta, ok := readvarint(&tab.remaining)
		if !ok || delta == 0 || uint64(delta)*quantum > ^uint64(0)-last.end {
			tab.remaining = nil
			return
		}
		last.end += uint64(delta) * quantum
		last.value += int32(v>>1) ^ -int32(v&1)
		tab.values = append(tab.values, last)
	}
}

func readvarint(pp *[]byte) (uint32, bool) {
	v, n := binary.Uvarint(*pp)
	if n <= 0 || n > 5 || v > 1<<32-1 {
		return 0, false
	}
	*pp = (*pp)[n:]
	return uint32(v), true
}
