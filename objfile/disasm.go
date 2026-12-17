package objfile

import (
	"encoding/binary"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"golang.org/x/arch/arm/armasm"
	"golang.org/x/arch/arm64/arm64asm"
	"golang.org/x/arch/loong64/loong64asm"
	"golang.org/x/arch/ppc64/ppc64asm"
	"golang.org/x/arch/riscv64/riscv64asm"
	"golang.org/x/arch/s390x/s390xasm"
	"golang.org/x/arch/x86/x86asm"

	"github.com/loov/disasm/avrasm"
	"github.com/loov/disasm/thumbasm"
	"github.com/loov/disasm/xtensaasm"
)

// These x/arch packages write shared decoder coverage state. Serialize
// only Decode calls into the same package made through Disassemble.
// Direct callers of x/arch cannot participate in these locks.
var decodeMu struct {
	arm, arm64, loong64, ppc64, riscv, s390x sync.Mutex
}

func decodeLocked[T any](mu *sync.Mutex, decode func() (T, error)) (T, error) {
	mu.Lock()
	defer mu.Unlock()
	return decode()
}

// Inst is a single decoded instruction.
type Inst struct {
	Addr uint64
	Len  int
	// Op is the decoder mnemonic (e.g. "LD1" for Go "VLD1"). PPC64
	// and s390x use the Go mnemonic for compatibility. Empty for data
	// and undecodable bytes.
	Op string
	// Text is the Go assembler syntax and GNU the native syntax, with
	// the symbol at a resolved address appended objdump style ("<f>").
	// Thumb, AVR and Xtensa have no Go syntax: Text is the native text
	// and GNU equals it for decoded instructions. Data and undecodable
	// bytes use architecture-independent pseudo-instructions.
	Text, GNU string
	// Ref is the absolute address the instruction refers to, when it
	// has one inside the binary: the target of a branch or call, or the
	// data a pc-relative load or lea addresses. Zero for none.
	Ref uint64
	// HasRef distinguishes a reference to address zero from none.
	HasRef bool
	// RefKnown is always true; it predates Ref being set on every arch.
	RefKnown bool
	// Call reports a call instruction; Ref is zero when the callee is
	// in a register.
	Call bool
}

// Disassemble decodes the machine code of fn. Undecodable bytes become
// BYTE pseudo-instructions so padding or data inside a function does
// not abort decoding.
func (b *Binary) Disassemble(fn *Func) ([]Inst, error) {
	if b.closed.Load() {
		return nil, ErrClosed
	}
	if fn.wasm != nil {
		return b.disassembleWasm(fn)
	}

	code, addr := fn.Code(), fn.Addr
	lookup := func(a uint64) (string, uint64) {
		// A Go archive contains unresolved relocation placeholders.
		if b.NoLayout {
			return "", 0
		}
		return b.Lookup(a)
	}
	// The x/arch native renderers print bare addresses; resolve records
	// what their Go renderers resolved so the same symbols are appended
	// to the native text, objdump style: "call 0x475ca0 <runtime.f>".
	var refs []string
	// Explicitly decoded operands take precedence over renderer lookups.
	var ref uint64
	var hasRef bool
	resolve := func(a uint64) (string, uint64) {
		name, base := lookup(a)
		if !b.NoLayout && !hasRef && b.Contains(a) {
			ref, hasRef = a, true
		}
		if name != "" {
			ref := name
			if a != base {
				ref = fmt.Sprintf("%s+%#x", name, a-base)
			}
			if !slices.Contains(refs, ref) {
				refs = append(refs, ref)
			}
		}
		return name, base
	}
	var insts []Inst
	emit := func(n int, op, text, gnu string, call bool) {
		for _, ref := range refs {
			gnu += " <" + ref + ">"
		}
		refs = refs[:0]
		if text == "" {
			text = gnu
		}
		insts = append(insts, Inst{Addr: addr, Len: n, Op: op, Text: text, GNU: gnu,
			Ref: ref, HasRef: hasRef, RefKnown: true, Call: call})
		ref, hasRef = 0, false
		code, addr = code[n:], addr+uint64(n)
	}
	emitNative := func(n int, op, text string, call, hasTarget bool, target uint64) {
		if hasTarget {
			resolve(target)
		}
		emit(n, op, "", text, call)
	}
	undecodable := func(n int) {
		n = min(n, len(code))
		var bytes strings.Builder
		for i, v := range code[:n] {
			if i > 0 {
				bytes.WriteString(", ")
			}
			fmt.Fprintf(&bytes, "0x%02x", v)
		}
		emit(n, "", "BYTE "+bytes.String(), ".byte "+bytes.String(), false)
	}
	reader := textReader{code, addr}
	// data emits w little-endian bytes as a data word: literal pools and
	// mapping-symbol data regions, spelled the same on every arch.
	data := func(w int) {
		w = min(w, len(code))
		var v uint64
		for i := w - 1; i >= 0; i-- {
			v = v<<8 | uint64(code[i])
		}
		directive := map[int]string{4: ".word", 2: ".short", 1: ".byte"}[w]
		gnu := fmt.Sprintf("%s %#0*x", directive, 2*w, v)
		text := gnu
		if w == 4 {
			text = fmt.Sprintf("WORD $%#08x", v) // what go tool objdump prints
		}
		emit(w, "", text, gnu, false)
	}

	switch b.Arch {
	case "amd64", "386":
		mode := map[string]int{"amd64": 64, "386": 32}[b.Arch]
		for len(code) > 0 {
			inst, err := x86asm.Decode(code, mode)
			if err != nil || inst.Len == 0 || inst.Op == 0 {
				undecodable(1)
				continue
			}
			if inst.Op == x86asm.VZEROUPPER || inst.Op == x86asm.VZEROALL {
				// x86asm consumes a ModRM byte these lack. The VEX bytes
				// are recorded as prefixes; the opcode follows them.
				n := 0
				for n < len(inst.Prefix) && inst.Prefix[n] != 0 {
					n++
				}
				inst.Len = n + 1
			}
			// x86asm skips symbol lookup at PC zero or zero displacement.
			for _, arg := range inst.Args {
				switch a := arg.(type) {
				case x86asm.Rel:
					resolve(addr + uint64(inst.Len) + uint64(a))
				case x86asm.Mem:
					if a.Base == x86asm.RIP && a.Segment == 0 {
						resolve(addr + uint64(inst.Len) + uint64(a.Disp))
					}
				}
			}
			call := inst.Op == x86asm.CALL || inst.Op == x86asm.LCALL
			emit(inst.Len, inst.Op.String(), x86asm.GoSyntax(inst, addr, resolve), x86asm.GNUSyntax(inst, addr, nil), call)
		}
	case "arm64":
		for len(code) > 0 {
			inst, err := decodeLocked(&decodeMu.arm64, func() (arm64asm.Inst, error) { return arm64asm.Decode(code) })
			if err != nil || inst.Op == 0 {
				undecodable(4)
				continue
			}
			pc := addr
			if inst.Op == arm64asm.ADRP {
				pc &^= 0xfff
			}
			call := inst.Op == arm64asm.BL || inst.Op == arm64asm.BLR
			emit(4, inst.Op.String(), arm64asm.GoSyntax(inst, pc, resolve, reader), arm64asm.GNUSyntax(inst), call)
		}
	case "arm":
		// A section without mapping symbols uses the Thumb bit on
		// function entries and infers ARM literal pools from loads.
		regions, mapped := b.arm32.section(b.textAt(addr))
		for len(code) > 0 {
			kind, n := regions.at(addr, len(code))
			rest := code[n:]
			code = code[:n]
			switch kind {
			case 't':
				var dec thumbasm.Decoder
				for len(code) > 0 {
					inst, err := dec.Decode(code, addr)
					if err != nil {
						undecodable(max(2, inst.Len))
						continue
					}
					emitNative(inst.Len, inst.Mnemonic, inst.Text, inst.Call, inst.HasTarget, inst.Target)
				}
			case 'd':
				for len(code) > 0 {
					switch n := len(code); {
					case n >= 4 && addr%4 == 0:
						data(4)
					case n >= 2 && addr%2 == 0:
						data(2)
					default:
						data(1)
					}
				}
			default:
				start := addr
				var pool map[int]bool
				if !mapped {
					pool = armPool(code)
				}
				for len(code) > 0 {
					if pool[int(addr-start)] {
						data(4)
						continue
					}
					inst, err := decodeLocked(&decodeMu.arm, func() (armasm.Inst, error) { return armasm.Decode(code, armasm.ModeARM) })
					if err != nil || inst.Len == 0 || inst.Op == 0 {
						undecodable(4)
						continue
					}
					symbol := resolve
					if mem, ok := inst.Args[1].(armasm.Mem); ok && mem.Base == armasm.PC && mem.Sign == 0 && mem.Mode == armasm.AddrOffset {
						// GoSyntax looks up the loaded value, not its address.
						resolve(uint64(uint32(addr) + 8 + uint32(mem.Offset)))
						symbol = lookup
					}
					call := inst.Op&^15 == armasm.BL_EQ || inst.Op&^15 == armasm.BLX_EQ
					emit(inst.Len, inst.Op.String(), armasm.GoSyntax(inst, addr, symbol, reader), armasm.GNUSyntax(inst), call)
				}
			}
			code = rest
		}
	case "avr":
		for len(code) > 0 {
			inst, err := avrasm.Decode(code, addr)
			if err != nil {
				undecodable(2)
				continue
			}
			emitNative(inst.Len, inst.Mnemonic, inst.Text, inst.Call, inst.HasTarget, inst.Target)
		}
	case "xtensa":
		literals := b.literalPools()
		for len(code) > 0 {
			inst, width, literal := nextXtensa(code, addr, literals)
			if literal {
				data(4)
				continue
			}
			if inst.Mnemonic == "" {
				undecodable(width)
				continue
			}
			emitNative(inst.Len, inst.Mnemonic, inst.Text, inst.Call, inst.HasTarget, inst.Target)
		}
	case "loong64":
		for len(code) > 0 {
			inst, err := decodeLocked(&decodeMu.loong64, func() (loong64asm.Inst, error) { return loong64asm.Decode(code) })
			if err != nil || inst.Op == 0 {
				undecodable(4)
				continue
			}
			if inst.Op != loong64asm.JIRL {
				for _, arg := range inst.Args {
					if off, ok := arg.(loong64asm.OffsetSimm); ok {
						resolve(addr + uint64(off.Imm))
					}
				}
			}
			call := inst.Op == loong64asm.BL || inst.Op == loong64asm.JIRL && inst.Args[0] != loong64asm.R0
			emit(4, inst.Op.String(), loong64asm.GoSyntax(inst, addr, resolve), loong64asm.GNUSyntax(inst), call)
		}
	case "ppc64", "ppc64le":
		for len(code) > 0 {
			inst, err := decodeLocked(&decodeMu.ppc64, func() (ppc64asm.Inst, error) { return ppc64asm.Decode(code, b.byteOrder) })
			if err != nil || inst.Len == 0 || inst.Op == 0 {
				undecodable(max(4, inst.Len))
				continue
			}
			for _, arg := range inst.Args {
				if label, ok := arg.(ppc64asm.Label); ok {
					resolve(uint64(int64(int32(label))))
				}
			}
			text := ppc64asm.GoSyntax(inst, addr, resolve)
			op, _, _ := strings.Cut(text, " ")
			var call bool
			switch inst.Op {
			case ppc64asm.BL, ppc64asm.BLA, ppc64asm.BCL, ppc64asm.BCLA, ppc64asm.BCLRL, ppc64asm.BCCTRL, ppc64asm.BCTARL:
				call = true
			}
			emit(inst.Len, op, text, ppc64asm.GNUSyntax(inst, addr), call)
		}
	case "riscv64", "riscv32":
		for len(code) > 0 {
			inst := decodeRISCV(code, b.Arch == "riscv32")
			if inst.Op == 0 {
				if code[0]&3 == 3 {
					undecodable(4)
				} else {
					undecodable(2)
				}
				continue
			}
			call := (inst.Op == riscv64asm.JAL || inst.Op == riscv64asm.JALR) && inst.Args[0] != riscv64asm.X0
			emit(inst.Len, inst.Op.String(), riscv64asm.GoSyntax(inst, addr, resolve, reader), riscv64asm.GNUSyntax(inst), call)
		}
	case "s390x":
		for len(code) > 0 {
			// x/arch checks only the first halfword before reading
			// the rest of the instruction.
			width := [4]int{2, 4, 4, 6}[code[0]>>6]
			if len(code) < width {
				undecodable(width)
				continue
			}
			inst, err := decodeLocked(&decodeMu.s390x, func() (s390xasm.Inst, error) { return s390xasm.Decode(code) })
			if err != nil || inst.Len == 0 || inst.Op == 0 {
				undecodable(width)
				continue
			}
			// s390xasm's Op.String is lowercase, like ppc64asm's.
			text := s390xasm.GoSyntax(inst, addr, resolve)
			op, _, _ := strings.Cut(text, " ")
			var call bool
			switch inst.Op {
			case s390xasm.BAS, s390xasm.BAL, s390xasm.BRAS, s390xasm.BRASL:
				call = true
			case s390xasm.BALR, s390xasm.BASR:
				call = inst.Args[1] != s390xasm.R0
			}
			emit(inst.Len, op, text, s390xasm.GNUSyntax(inst, addr), call)
		}
	default:
		return nil, fmt.Errorf("unsupported architecture %q", b.Arch)
	}
	return insts, nil
}

// decodeRISCV adapts compressed encodings that change meaning with XLEN.
// An unknown encoding returns an empty instruction.
func decodeRISCV(code []byte, rv32 bool) riscv64asm.Inst {
	decodeMu.riscv.Lock()
	defer decodeMu.riscv.Unlock()
	if rv32 && len(code) >= 2 && code[0]&3 != 3 {
		enc := binary.LittleEndian.Uint16(code)
		switch enc & 0xe003 {
		case 0x2001: // C.JAL has the same displacement as C.J.
			inst, err := riscv64asm.Decode([]byte{code[0], code[1] | 0x80})
			if err != nil {
				return riscv64asm.Inst{}
			}
			inst.Enc = uint32(enc)
			inst.Args[0] = riscv64asm.X1
			return inst
		case 0x6000, 0xe000, 0x6002, 0xe002:
			// C.FLW and C.FSW (including the SP forms) address memory
			// like C.LW and C.SW, but use floating-point registers.
			word := enc &^ 0x2000
			f0 := word&0xef83 == 0x4002 // C.FLWSP allows f0. C.LWSP forbids x0.
			if f0 {
				word |= 1 << 7
			}
			inst, err := riscv64asm.Decode([]byte{byte(word), byte(word >> 8)})
			if err != nil {
				return riscv64asm.Inst{}
			}
			inst.Enc = uint32(enc)
			inst.Op = riscv64asm.FLW
			if enc&0x8000 != 0 {
				inst.Op = riscv64asm.FSW
			}
			inst.Args[0] = riscv64asm.F0 + (inst.Args[0].(riscv64asm.Reg) - riscv64asm.X0)
			if f0 {
				inst.Args[0] = riscv64asm.F0
			}
			return inst
		}
	}
	inst, err := riscv64asm.Decode(code)
	if err != nil || inst.Len == 0 {
		return riscv64asm.Inst{}
	}
	if rv32 && inst.Len == 2 {
		switch inst.Op {
		case riscv64asm.ADDW, riscv64asm.SUBW:
			return riscv64asm.Inst{}
		case riscv64asm.SLLI, riscv64asm.SRLI, riscv64asm.SRAI:
			if inst.Enc&(1<<12) != 0 {
				return riscv64asm.Inst{}
			}
		}
	}
	return inst
}

// textReader serves the function's code at its virtual address, so
// GoSyntax can render pc-relative literal loads as constants.
type textReader struct {
	code []byte
	addr uint64
}

func (r textReader) ReadAt(p []byte, off int64) (int, error) {
	if off < int64(r.addr) || off-int64(r.addr) >= int64(len(r.code)) {
		return 0, io.EOF
	}
	n := copy(p, r.code[off-int64(r.addr):])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// loadXtensaProps records complete literal words from the ELF .xt.prop
// table. Each entry holds three 32-bit fields: address, size and flags.
func (b *Binary) loadXtensaProps(props []byte) {
	const literal = 1 // XTENSA_PROP_LITERAL
	for ; len(props) >= 12; props = props[12:] {
		if binary.LittleEndian.Uint32(props[8:])&literal == 0 {
			continue
		}
		addr := uint64(binary.LittleEndian.Uint32(props))
		size := uint64(binary.LittleEndian.Uint32(props[4:]))
		sec := b.textAt(addr)
		if addr%4 != 0 || sec == nil || size > uint64(len(sec.data))-(addr-sec.addr) {
			continue
		}
		if b.xtensaLiterals == nil {
			b.xtensaLiterals = map[uint64]bool{}
		}
		for off := uint64(0); off+4 <= size; off += 4 {
			b.xtensaLiterals[addr+off] = true
		}
	}
}

// nextXtensa gives discovery and rendering identical recovery and literal
// boundaries. A two- or three-byte instruction cannot overlap a pool.
func nextXtensa(code []byte, addr uint64, pool map[uint64]bool) (inst xtensaasm.Inst, width int, literal bool) {
	if pool[addr] {
		return inst, min(4, len(code)), len(code) >= 4
	}
	if n := 4 - int(addr&3); n < 3 && len(code) > n && pool[addr+uint64(n)] {
		code = code[:n]
	}
	inst, err := xtensaasm.Decode(code, addr)
	if err != nil {
		return xtensaasm.Inst{}, min(len(code), max(1, inst.Len)), false
	}
	return inst, inst.Len, false
}

// literalPools supplements explicit properties with L32R targets. L32R
// only addresses earlier words, so process loads in reverse address order
// and discard apparent instructions that turn out to be literal bytes.
func (b *Binary) literalPools() map[uint64]bool {
	b.xtensaLiteralsOnce.Do(func() {
		pool := b.xtensaLiterals
		if pool == nil {
			pool = map[uint64]bool{}
			b.xtensaLiterals = pool
		}
		type load struct{ pc, target uint64 }
		var loads []load
		for _, fn := range slices.Backward(b.Funcs) {
			code, addr := fn.Code(), fn.Addr
			loads = loads[:0]
			for len(code) > 0 {
				inst, n, literal := nextXtensa(code, addr, pool)
				// Embedded words can throw off instruction alignment. An
				// aligned L32R of the immediately preceding word gives a
				// fresh boundary even when the previous decode crosses it.
				if delta := 4 - int(addr&3); !literal && delta < n && len(code) >= delta+3 && code[delta]&15 == 1 {
					pc := addr + uint64(delta)
					if next, err := xtensaasm.Decode(code[delta:], pc); err == nil && next.Target+4 == pc {
						n = delta
						inst = xtensaasm.Inst{}
					}
				}
				if inst.Mnemonic == "L32R" && inst.Target+4 <= addr {
					loads = append(loads, load{addr, inst.Target})
				}
				code, addr = code[n:], addr+uint64(n)
			}
			for _, l := range slices.Backward(loads) {
				if !pool[l.pc&^3] && !pool[(l.pc+2)&^3] {
					pool[l.target] = true
				}
			}
		}
	})
	return b.xtensaLiterals
}
