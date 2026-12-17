package objfile

import (
	"cmp"
	"encoding/binary"
	"slices"
)

// armRegion starts an ARM ($a), Thumb ($t) or data ($d) region, per the
// ELF for the Arm Architecture mapping symbols.
type armRegion struct {
	addr uint64
	kind byte // 'a', 't' or 'd'
}

type armRegions struct {
	mapping, funcs []armRegion // each sorted by addr
}

// armRegionsBuilder collects the two sources of regions while the
// symbol table is walked: mapping symbols, and failing those, the Thumb
// bit of function symbols.
type armRegionsBuilder struct {
	mapping []armRegion
	funcs   []armRegion
	thumb   bool
}

// addMapping records a mapping symbol; the caller checks it lies in a
// text section.
func (b *armRegionsBuilder) addMapping(name string, addr uint64) {
	if len(name) < 2 || name[0] != '$' {
		return
	}
	switch name[1] {
	case 'a', 't', 'd':
		if len(name) == 2 || name[2] == '.' {
			b.mapping = append(b.mapping, armRegion{addr: addr, kind: name[1]})
		}
	}
}

// addFunc records a function symbol's raw value, whose low bit marks a
// Thumb function.
func (b *armRegionsBuilder) addFunc(value uint64) {
	if value == 0 {
		return
	}
	kind := byte('a')
	if value&1 != 0 {
		kind, b.thumb = 't', true
	}
	b.funcs = append(b.funcs, armRegion{addr: value &^ 1, kind: kind})
}

// Keep both sources. Different object files can contribute executable
// sections with and without mapping symbols to the same binary.
func (b *armRegionsBuilder) regions() *armRegions {
	if !b.thumb && len(b.mapping) == 0 {
		return nil
	}
	byAddr := func(x, y armRegion) int { return cmp.Compare(x.addr, y.addr) }
	slices.SortStableFunc(b.mapping, byAddr)
	slices.SortStableFunc(b.funcs, byAddr)
	return &armRegions{mapping: b.mapping, funcs: b.funcs}
}

type armSection []armRegion

// section prefers explicit mapping symbols within this section. Without
// them function symbols select ARM or Thumb, defaulting to ARM.
func (r *armRegions) section(sec *textSection) (regions armSection, mapped bool) {
	if r == nil || sec == nil {
		return nil, false
	}
	within := func(all []armRegion) armSection {
		i, _ := slices.BinarySearchFunc(all, sec.addr, compareRegion)
		all = all[i:]
		j, _ := slices.BinarySearchFunc(all, uint64(len(sec.data)), func(s armRegion, n uint64) int {
			return cmp.Compare(s.addr-sec.addr, n)
		})
		return all[:j]
	}
	if m := within(r.mapping); len(m) > 0 {
		return m, true
	}
	return within(r.funcs), false
}

func compareRegion(s armRegion, addr uint64) int { return cmp.Compare(s.addr, addr) }

// at returns the region kind and the number of bytes remaining up to
// the next boundary. Measuring distances avoids wrapping end addresses.
func (r armSection) at(addr uint64, remaining int) (kind byte, n int) {
	kind, n = 'a', remaining
	i, found := slices.BinarySearchFunc(r, addr, compareRegion)
	if !found {
		i--
	}
	// Several mapping symbols may share an address; the last one wins.
	for i+1 < len(r) && r[i+1].addr == addr {
		i++
	}
	if i >= 0 {
		kind = r[i].kind
	}
	if i+1 < len(r) && r[i+1].addr-addr < uint64(n) {
		n = int(r[i+1].addr - addr)
	}
	return kind, n
}

// armPool finds the literal-pool words of an ARM-mode body from the
// pc-relative LDR and VLDR that read them, keyed by offset into code.
// Used when this section has no mapping symbols.
func armPool(code []byte) map[int]bool {
	type load struct{ source, target int }
	var loads []load
	targets := map[int]bool{}
	n := len(code) &^ 3
	for i := 0; i < n; i += 4 {
		w := binary.LittleEndian.Uint32(code[i:])
		if w>>28 == 0xF { // unconditional space: PLD etc., not a load
			continue
		}
		var off, size int
		switch {
		case w&0x0F7F0000 == 0x051F0000: // LDR Rt, [PC, ±imm12]
			off, size = int(w&0xFFF), 4
		case w&0x0F3F0E00 == 0x0D1F0A00: // VLDR Fd, [PC, ±imm8*4]
			off, size = int(w&0xFF)*4, 4
			if w&0x100 != 0 { // double precision
				size = 8
			}
		default:
			continue
		}
		if w&0x00800000 == 0 { // U bit clear: subtract the offset
			off = -off
		}
		target := i + 8 + off
		for j := 0; j < size; j += 4 {
			if p := target + j; p != i && 0 <= p && p+4 <= n {
				loads = append(loads, load{i, p})
				targets[p] = true
			}
		}
	}
	// Prefer loads whose sources are unambiguous. For mutually
	// referring words, prefer code at the beginning of the function.
	pool := map[int]bool{}
	for _, l := range loads {
		if !targets[l.source] {
			pool[l.target] = true
		}
	}
	for _, l := range loads {
		if !pool[l.source] && targets[l.target] {
			delete(targets, l.source) // committed to code
			pool[l.target] = true
		}
	}
	return pool
}
