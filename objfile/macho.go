package objfile

import (
	"bytes"
	"debug/dwarf"
	"debug/macho"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Decode nlist_64 directly to avoid an intermediate debug/macho
// symbol table. Keep owned names and load DWARF lazily.
const (
	machoMagic64   = 0xfeedfacf
	machoCPUAmd64  = 0x01000007
	machoCPUArm64  = 0x0100000c
	machoSegment64 = 0x19
	machoSymtab    = 0x2
	machoUUID      = 0x1b
	// Section flags marking code.
	machoPureInstructions = 0x80000000
	machoSomeInstructions = 0x00000400
	machoStab             = 0xe0 // N_STAB mask in n_type
)

func openMachO(data []byte) (*Binary, error) {
	var order binary.ByteOrder = binary.LittleEndian
	switch binary.LittleEndian.Uint32(data) {
	case machoMagic64:
	case 0xcffaedfe:
		order = binary.BigEndian
	default:
		return nil, fmt.Errorf("unsupported Mach-O magic %#x (only 64-bit files)", binary.LittleEndian.Uint32(data))
	}
	if len(data) < 32 {
		return nil, fmt.Errorf("truncated Mach-O header")
	}
	bin := &Binary{byteOrder: binary.LittleEndian}
	bin.machCPU = order.Uint32(data[4:])
	switch bin.machCPU {
	case machoCPUAmd64:
		bin.Arch = "amd64"
	case machoCPUArm64:
		bin.Arch = "arm64"
	default:
		return nil, fmt.Errorf("unsupported Mach-O cpu %#x", order.Uint32(data[4:]))
	}
	ncmds := order.Uint32(data[16:])
	cmds := sectionSlice(data, 32, uint64(order.Uint32(data[20:])))
	if cmds == nil {
		return nil, fmt.Errorf("truncated Mach-O load commands")
	}

	name16 := func(b []byte) string {
		name, _, _ := bytes.Cut(b[:16], []byte{0})
		return string(name)
	}
	var symoff, nsyms, stroff, strsize uint32
	var pclntab []byte
	var hasDWARF bool
	type section struct{ addr, size, off uint64 }
	var sections []section
	var textMap []byte
	for range ncmds {
		if len(cmds) < 8 {
			return nil, fmt.Errorf("truncated Mach-O load command")
		}
		cmd, size := order.Uint32(cmds), order.Uint32(cmds[4:])
		if uint64(size) > uint64(len(cmds)) || size < 8 {
			return nil, fmt.Errorf("corrupt Mach-O load command")
		}
		body := cmds[:size]
		cmds = cmds[size:]
		switch cmd {
		case machoSegment64:
			if len(body) < 72 {
				return nil, fmt.Errorf("truncated segment command")
			}
			prot := order.Uint32(body[60:])
			loaded := prot != 0 && order.Uint64(body[32:]) != 0
			nsects := order.Uint32(body[64:])
			secs := body[72:]
			for range nsects {
				if len(secs) < 80 {
					return nil, fmt.Errorf("truncated section header")
				}
				sec := secs[:80]
				secs = secs[80:]
				sectname := name16(sec)
				addr, size := order.Uint64(sec[32:]), order.Uint64(sec[40:])
				off, flags := order.Uint32(sec[48:]), order.Uint32(sec[64:])
				if loaded {
					bin.addRange(addr, size)
					sections = append(sections, section{addr, size, uint64(off)})
				} else {
					sections = append(sections, section{})
				}
				switch {
				case loaded && prot&4 != 0 && flags&(machoPureInstructions|machoSomeInstructions) != 0:
					code := sectionSlice(data, uint64(off), size)
					if code == nil && size != 0 {
						return nil, fmt.Errorf("truncated Mach-O code section %q", sectname)
					}
					bin.addText(addr, code)
					if sectname == "__text" {
						bin.textAddr = addr
					}
				case sectname == "__gopclntab":
					pclntab = sectionSlice(data, uint64(off), size)
				case sectname == "__debug_info" || sectname == "__zdebug_info":
					hasDWARF = hasDWARF || size > 0 && sectionSlice(data, uint64(off), size) != nil
				}
			}
		case machoUUID:
			if len(body) < 24 {
				return nil, fmt.Errorf("truncated Mach-O UUID")
			}
			bin.machUUID = body[8:24]
		case machoSymtab:
			if len(body) < 24 {
				return nil, fmt.Errorf("truncated symtab command")
			}
			symoff, nsyms = order.Uint32(body[8:]), order.Uint32(body[12:])
			stroff, strsize = order.Uint32(body[16:]), order.Uint32(body[20:])
		}
	}
	if bin.texts == nil {
		return nil, fmt.Errorf("no __text section")
	}

	bin.sortText()
	// nlist_64: n_strx u32, n_type u8, n_sect u8, n_desc u16, n_value u64.
	syms := sectionSlice(data, uint64(symoff), uint64(nsyms)*16)
	strs := sectionSlice(data, uint64(stroff), uint64(strsize))
	if nsyms > 0 && (syms == nil || strs == nil) {
		return nil, fmt.Errorf("truncated Mach-O symbol table")
	}
	for i := range int(nsyms) {
		e := syms[i*16:]
		// Only N_SECT entries have an address in a loaded section.
		if e[4]&(machoStab|0x0e) != 0x0e || e[5] == 0 || int(e[5]) > len(sections) {
			continue
		}
		sec := sections[e[5]-1]
		value := order.Uint64(e[8:])
		if value < sec.addr || value-sec.addr >= sec.size {
			continue
		}
		strx := order.Uint32(e)
		if strx >= uint32(len(strs)) {
			continue
		}
		name := strings.TrimPrefix(cstring(strs, strx), "_")

		kind := symData
		if bin.textAt(value) != nil {
			kind = symText
		}
		if name == "runtime.textsectionmap" {
			if raw := sectionSlice(data, sec.off, sec.size); raw != nil {
				textMap = raw[value-sec.addr:]
			}
		}
		bin.addSym(name, value, 0, kind)
	}
	bin.loadPclntab(pclntab, textMap)
	if hasDWARF {
		bin.dwarf = func() (*dwarf.Data, error) {
			mf, err := macho.NewFile(bytes.NewReader(data))
			if err != nil {
				return nil, err
			}
			return mf.DWARF()
		}
	}
	return bin, nil
}

// Resolve the companion path now, since the first line lookup can
// happen after a working-directory change.
func (b *Binary) loadCompanionDWARF(path string) {
	path, err := filepath.Abs(path)
	if err != nil {
		return
	}
	dsym := filepath.Join(path+".dSYM", "Contents", "Resources", "DWARF", filepath.Base(path))
	if _, err := os.Stat(dsym); err != nil {
		return
	}
	b.dwarf = func() (*dwarf.Data, error) {
		f, err := os.Open(dsym)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		fat, err := macho.NewFatFile(f)
		if errors.Is(err, macho.ErrNotFat) {
			thin, err := macho.NewFile(f)
			if err != nil {
				return nil, err
			}
			if b.matchesMach(thin) {
				return thin.DWARF()
			}
		} else if err != nil {
			return nil, err
		} else {
			for _, a := range fat.Arches {
				if b.matchesMach(a.File) {
					return a.DWARF()
				}
			}
		}
		return nil, fmt.Errorf("no matching Mach-O image in %q", dsym)
	}
}

func (b *Binary) matchesMach(f *macho.File) bool {
	if uint32(f.Cpu) != b.machCPU {
		return false
	}
	if b.machUUID == nil {
		return true
	}
	for _, l := range f.Loads {
		raw := l.Raw()
		if len(raw) >= 24 && f.ByteOrder.Uint32(raw) == machoUUID {
			return bytes.Equal(b.machUUID, raw[8:24])
		}
	}
	return false
}
