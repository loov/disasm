package thumbasm

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestFuzzObjdump generates random instances of every encoding, wraps them
// in a minimal ELF and compares the decoding with llvm-objdump. It runs
// only when THUMBASM_FUZZ is set, since it depends on an external tool.
func TestFuzzObjdump(t *testing.T) {
	if os.Getenv("THUMBASM_FUZZ") == "" {
		t.Skip("THUMBASM_FUZZ not set")
	}
	prepare.Do(compileTables)
	rng := rand.New(rand.NewPCG(1, 2))
	const perEncoding = 40
	const textAddr = 0x10000

	// Each sample is followed by four NOPs: enough to resynchronise after
	// a length disagreement and to drain any IT block it opened.
	var text bytes.Buffer
	type sample struct {
		addr uint64
		seed *encoding
	}
	var samples []sample
	for i := range encodings {
		e := &encodings[i]
		for range perEncoding {
			x := e.value | rng.Uint32()&^e.mask
			x = x&^e.sbMask | e.sbValue
			if e.width == 16 {
				x &= 0xffff
			}
			samples = append(samples, sample{textAddr + uint64(text.Len()), e})
			if e.width == 32 {
				binary.Write(&text, binary.LittleEndian, uint16(x>>16))
				binary.Write(&text, binary.LittleEndian, uint16(x))
			} else {
				binary.Write(&text, binary.LittleEndian, uint16(x))
			}
			for range 4 {
				binary.Write(&text, binary.LittleEndian, uint16(0xbf00))
			}
		}
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "fuzz.elf")
	if err := os.WriteFile(path, minimalELF(text.Bytes(), textAddr), 0o644); err != nil {
		t.Fatal(err)
	}
	ref := objdump(t, path, "thumbv8a-none-eabi")
	data := text.Bytes()
	compared := map[string]int{}

	var total, unknown, skipped, other int
	for _, s := range samples {
		pc := s.addr
		code := data[pc-textAddr:]
		var dec Decoder
		inst, enc, err := dec.decode(code, pc)
		row := ref[pc]
		if err := row.checkWidth(inst.Len); err != nil {
			t.Fatalf("%#x (%s): %v", pc, s.seed.name, err)
		}
		if !row.known() {
			unknown++
			continue
		}
		if enc != nil && enc != s.seed {
			other++
		}
		if acceptedDifference(code[:inst.Len], inst, row.text) {
			skipped++
			continue
		}
		if enc == nil {
			t.Errorf("%#x: %v (seed %s: %v), objdump %q", pc, err, s.seed.name, debugDecode(code, pc, s.seed), row.text)
			continue
		}
		compared[enc.name]++
		total++
		if !matches(inst, row.text, pc) {
			t.Errorf("%s %#x (%x): got %q, objdump %q", enc.name, pc, code[:inst.Len], inst.Text, row.text)
		}
	}
	if total == 0 {
		t.Fatal("no Thumb instructions compared")
	}
	t.Logf("%d comparisons covering %d selected encodings, %d unknown to objdump, %d skipped, %d differing from seed", total, len(compared), unknown, skipped, other)
}

// LLVM wraps UNPREDICTABLE D-register lists past d31 back to d0,
// or prints the adjacent control register fpinst2.
var wrappedList = regexp.MustCompile(`d3[01](?:\[\])?, d[01]\b`)

// Limit exceptions to specific aliases, deprecated operands, and
// UNPREDICTABLE bit combinations that LLVM chooses to disassemble.
func acceptedDifference(code []byte, inst Inst, ref string) bool {
	first := binary.LittleEndian.Uint16(code)
	last := binary.LittleEndian.Uint16(code[len(code)-2:])
	switch inst.Mnemonic {
	case "CLZ", "RBIT", "REV", "REV16", "REVSH":
		return len(code) == 4 && first&15 != last&15
	case "BFC", "BFI":
		return last&31 < (last>>10&28 | last>>6&3)
	case "IT":
		return first>>4&15 == 15
	case "CPSID", "CPSIE":
		return strings.Contains(ref, " none")
	case "LDC", "LDRD":
		return first&15 == 15 && first&0x120 != 0x100
	case "LDR", "STR":
		if reg, ok := strings.CutPrefix(inst.Text, "pop {"); ok {
			return normalize(ref) == normalize("ldr "+strings.TrimSuffix(reg, "}")+", [sp], #4")
		}
		if reg, ok := strings.CutPrefix(inst.Text, "push {"); ok {
			return normalize(ref) == normalize("str "+strings.TrimSuffix(reg, "}")+", [sp, #-4]!")
		}
	case "CLRBHB":
		return ref == "hint.w #0x16"
	case "ESB":
		return ref == "hint.w #0x10"
	case "TSB":
		return ref == "hint.w #0x12"
	case "":
		return strings.HasPrefix(ref, "hint") || strings.Contains(ref, "fpinst") ||
			strings.HasPrefix(ref, "strd ") && strings.Contains(ref, "[pc") ||
			(strings.HasPrefix(ref, "vld") || strings.HasPrefix(ref, "vst")) && wrappedList.MatchString(ref)
	}
	return false
}

// debugDecode reports why a specific encoding rejected an instruction.
func debugDecode(code []byte, pc uint64, e *encoding) string {
	x := uint32(binary.LittleEndian.Uint16(code))
	if e.width == 32 {
		x = x<<16 | uint32(binary.LittleEndian.Uint16(code[2:]))
	}
	ev := &env{vars: map[string]value{}}
	for _, f := range e.fields {
		ev.set(f.name, mkBits(uint64(x>>uint(f.lo)), f.n))
	}
	if e.condExpr != nil {
		if v, err := ev.eval(e.condExpr); err != nil {
			return fmt.Sprintf("cond %q: %v", e.cond, err)
		} else if !v.truthy() {
			return fmt.Sprintf("condition %q is false", e.cond)
		}
	}
	if e.prog != nil {
		if err := ev.run(e.prog); err != nil {
			return fmt.Sprintf("decode: %v", err)
		}
	}
	if e.aliasExpr != nil {
		if v, err := ev.eval(e.aliasExpr); err != nil {
			return fmt.Sprintf("alias %q: %v", e.alias, err)
		} else if !v.truthy() {
			return fmt.Sprintf("alias %q is false", e.alias)
		}
	}
	f := &formatter{enc: e, env: ev, raw: x, pc: pc, width: e.width, cond: 14}
	text, err := f.format()
	if err != nil {
		return fmt.Sprintf("format: %v", err)
	}
	return "formatted " + text
}

func TestSelectedEncoding(t *testing.T) {
	var d Decoder
	code := []byte{0xaf, 0xf2, 0, 0}
	inst, alias, err := d.decode(code, 0)
	if err != nil || alias.name != "SUB_ADR_T2" {
		t.Fatalf("expected zero-offset alias, got %q, %v", inst.Text, err)
	}
	if got := debugDecode(code, 0, alias); got != "formatted "+inst.Text {
		t.Error(got)
	}
	code[2] = 1
	inst, base, err := d.decode(code, 0)
	if err != nil || base.name != "ADR_T2" {
		t.Fatalf("expected ADR, got %q, %v", inst.Text, err)
	}
	if got := debugDecode(code, 0, alias); !strings.HasSuffix(got, "is false") {
		t.Error(got)
	}
	for _, code := range [][]byte{{0xd0, 0xe9, 0, 0x23}, {0x9f, 0xe9, 0, 0x23}, {0xbf, 0xf3, 0x6f, 0x8f}} {
		inst, err := d.Decode(code, 0)
		if err != nil || acceptedDifference(code, inst, inst.Text) {
			t.Errorf("valid encoding excluded: %x %q, %v", code, inst.Text, err)
		}
	}
}

// minimalELF wraps code in an ELF32 ARM executable with a .text section
// and a $t mapping symbol, enough for objdump to disassemble it as Thumb.
func minimalELF(code []byte, addr uint64) []byte {
	var b bytes.Buffer
	le := binary.LittleEndian
	// Layout: ehdr(52) | code | shstrtab | strtab | symtab | shdrs
	const ehsz = 52
	codeOff := ehsz
	shstr := []byte("\x00.text\x00.shstrtab\x00.strtab\x00.symtab\x00")
	shstrOff := codeOff + len(code)
	strtab := []byte("\x00$t\x00")
	strtabOff := shstrOff + len(shstr)
	// symtab: null + $t (st_name=1, value=addr, size 0, info NOTYPE LOCAL, shndx=1)
	var symtab bytes.Buffer
	symtab.Write(make([]byte, 16))
	binary.Write(&symtab, le, uint32(1))
	binary.Write(&symtab, le, uint32(addr))
	binary.Write(&symtab, le, uint32(0))
	symtab.WriteByte(0) // info
	symtab.WriteByte(0) // other
	binary.Write(&symtab, le, uint16(1))
	symtabOff := (strtabOff + len(strtab) + 3) &^ 3
	shOff := symtabOff + symtab.Len()

	// ELF header
	b.Write([]byte{0x7f, 'E', 'L', 'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	binary.Write(&b, le, uint16(2))         // ET_EXEC
	binary.Write(&b, le, uint16(40))        // EM_ARM
	binary.Write(&b, le, uint32(1))         // version
	binary.Write(&b, le, uint32(addr))      // entry
	binary.Write(&b, le, uint32(0))         // phoff
	binary.Write(&b, le, uint32(shOff))     // shoff
	binary.Write(&b, le, uint32(0x5000000)) // flags: EABI5
	binary.Write(&b, le, uint16(ehsz))
	binary.Write(&b, le, uint16(32)) // phentsize
	binary.Write(&b, le, uint16(0))  // phnum
	binary.Write(&b, le, uint16(40)) // shentsize
	binary.Write(&b, le, uint16(5))  // shnum
	binary.Write(&b, le, uint16(2))  // shstrndx
	b.Write(code)
	b.Write(shstr)
	b.Write(strtab)
	for b.Len() < symtabOff {
		b.WriteByte(0)
	}
	b.Write(symtab.Bytes())
	shdr := func(name, typ, flags, addr, off, size, link, info, align, entsize uint32) {
		for _, v := range []uint32{name, typ, flags, addr, off, size, link, info, align, entsize} {
			binary.Write(&b, le, v)
		}
	}
	shdr(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	shdr(1, 1, 6, uint32(addr), uint32(codeOff), uint32(len(code)), 0, 0, 4, 0) // .text PROGBITS ALLOC|EXEC
	shdr(7, 3, 0, 0, uint32(shstrOff), uint32(len(shstr)), 0, 0, 1, 0)          // .shstrtab
	shdr(17, 3, 0, 0, uint32(strtabOff), uint32(len(strtab)), 0, 0, 1, 0)       // .strtab
	shdr(25, 2, 0, 0, uint32(symtabOff), uint32(symtab.Len()), 3, 2, 4, 16)     // .symtab
	return b.Bytes()
}
