package avrasm

import (
	"bufio"
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestDecode(t *testing.T) {
	tests := []struct {
		words  []uint16
		pc     uint64
		want   string
		target uint64
	}{
		{[]uint16{0x0000}, 0, "nop", 0},
		{[]uint16{0x011b}, 0, "movw r2, r22", 0},
		{[]uint16{0xe081}, 0, "ldi r24, 0x01", 0},
		{[]uint16{0x2d9f}, 0, "mov r25, r15", 0},
		{[]uint16{0x2399}, 0, "and r25, r25", 0},
		{[]uint16{0xf40a}, 0xe22, "brpl 0xe26", 0xe26},
		{[]uint16{0xf451}, 0xe2a, "brne 0xe40", 0xe40},
		{[]uint16{0x940e, 0x0658}, 0xe2e, "call 0xcb0", 0xcb0},
		{[]uint16{0x940c, 0x0658}, 0, "jmp 0xcb0", 0xcb0},
		{[]uint16{0x1982}, 0, "sub r24, r2", 0},
		{[]uint16{0x0993}, 0, "sbc r25, r3", 0},
		{[]uint16{0x9649}, 0, "adiw r24, 0x19", 0},
		{[]uint16{0x879c}, 0, "std Y+12, r25", 0},
		{[]uint16{0x8398}, 0, "st Y, r25", 0},
		{[]uint16{0x8188}, 0, "ld r24, Y", 0},
		{[]uint16{0x8189}, 0, "ldd r24, Y+1", 0},
		{[]uint16{0x8180}, 0, "ld r24, Z", 0},
		{[]uint16{0x9181}, 0, "ld r24, Z+", 0},
		{[]uint16{0x918d}, 0, "ld r24, X+", 0},
		{[]uint16{0x92cf}, 0, "push r12", 0},
		{[]uint16{0x91cf}, 0, "pop r28", 0},
		{[]uint16{0x9180, 0x0100}, 0, "lds r24, 0x0100", 0},
		{[]uint16{0x9380, 0x0100}, 0, "sts 0x0100, r24", 0},
		{[]uint16{0xb78f}, 0, "in r24, 0x3f", 0},
		{[]uint16{0xbf8f}, 0, "out 0x3f, r24", 0},
		{[]uint16{0x9a9f}, 0, "sbi 0x13, 7", 0},
		{[]uint16{0xfd87}, 0, "sbrc r24, 7", 0},
		{[]uint16{0x9508}, 0, "ret", 0},
		{[]uint16{0x9518}, 0, "reti", 0},
		{[]uint16{0x94f8}, 0, "cli", 0},
		{[]uint16{0x9478}, 0, "sei", 0},
		{[]uint16{0x9588}, 0, "sleep", 0},
		{[]uint16{0x95a8}, 0, "wdr", 0},
		{[]uint16{0x95c8}, 0, "lpm", 0},
		{[]uint16{0x9185}, 0, "lpm r24, Z+", 0},
		{[]uint16{0xcfff}, 0x100, "rjmp 0x100", 0x100},
		{[]uint16{0xc001}, 0x100, "rjmp 0x104", 0x104},
		{[]uint16{0xd002}, 0x100, "rcall 0x106", 0x106},
		{[]uint16{0x9f9c}, 0, "mul r25, r28", 0},
		{[]uint16{0x9586}, 0, "lsr r24", 0},
		{[]uint16{0x9587}, 0, "ror r24", 0},
		{[]uint16{0x9582}, 0, "swap r24", 0},
		{[]uint16{0x9580}, 0, "com r24", 0},
		{[]uint16{0x3083}, 0, "cpi r24, 0x03", 0},
		{[]uint16{0x0510}, 0, "cpc r17, r0", 0},
		{[]uint16{0x9409}, 0, "ijmp", 0},
		{[]uint16{0x9509}, 0, "icall", 0},
		{[]uint16{0x9519}, 0, "eicall", 0},
		{[]uint16{0x940e, 0}, 0, "call 0x0", 0},
		{[]uint16{0xdffe}, 2, "rcall 0x0", 0},
		{[]uint16{0xcffe}, 0, "rjmp .-4", 0},
		{[]uint16{0xf3f1}, 0, "breq .-4", 0},
		{[]uint16{0xd000}, 0x7ffffe, "rcall .+0", 0},
		{[]uint16{0x0298}, 0, "muls r25, r24", 0},
		{[]uint16{0x9701}, 0, "sbiw r24, 0x01", 0},
	}
	for _, test := range tests {
		var code []byte
		for _, w := range test.words {
			code = binary.LittleEndian.AppendUint16(code, w)
		}
		inst, err := Decode(code, test.pc)
		if err != nil {
			t.Errorf("%x: %v", test.words, err)
			continue
		}
		if inst.Text != test.want {
			t.Errorf("%x: got %q, want %q", test.words, inst.Text, test.want)
		}
		mn, _, _ := strings.Cut(test.want, " ")
		if inst.Len != len(code) || inst.Call != strings.HasSuffix(mn, "call") {
			t.Errorf("%x: unexpected length or call flag: %+v", test.words, inst)
		}
		if inst.HasTarget != (test.target != 0 || strings.HasSuffix(test.want, " 0x0")) || inst.Target != test.target {
			t.Errorf("%x: Target = %#x (present %v), want %#x", test.words, inst.Target, inst.HasTarget, test.target)
		}
	}
}

func TestDecodeErrors(t *testing.T) {
	for _, code := range [][]byte{nil, {0}, {0x0e, 0x94}, {0x00, 0x90, 0}} {
		if _, err := Decode(code, 0); err != errShort {
			t.Errorf("%x: got %v, want truncated instruction", code, err)
		}
	}
	if _, err := Decode([]byte{0xff, 0xff}, 0); err != errUnknown {
		t.Errorf("ffff: got %v, want unknown instruction", err)
	}
}

// TestCompareObjdump decodes the .text of the ELF in AVRASM_ELF and
// compares with GNU avr-objdump (OBJDUMP, default gobjdump on PATH, as
// Homebrew's binutils installs it). A development check; skipped unless
// AVRASM_ELF is set.
func TestCompareObjdump(t *testing.T) {
	path := os.Getenv("AVRASM_ELF")
	if path == "" {
		t.Skip("AVRASM_ELF not set")
	}
	f, err := elf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	text := f.Section(".text")
	if text == nil {
		t.Fatal("missing .text section")
	}
	data, err := text.Data()
	if err != nil {
		t.Fatal(err)
	}
	compareObjdump(t, path, text.Addr, data)
}

func compareObjdump(t *testing.T, path string, base uint64, data []byte) {
	t.Helper()
	objdump := os.Getenv("OBJDUMP")
	if objdump == "" {
		objdump = "gobjdump"
	}
	out, err := exec.Command(objdump, "-d", "-z", "-j", ".text", "--", path).CombinedOutput()
	if err != nil {
		t.Fatalf("objdump: %v\n%s", err, out)
	}
	if err := compareOutput(base, data, out); err != nil {
		t.Fatal(err)
	}
}

var instructionLine = regexp.MustCompile(`^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*(\S+)\s*([^;]*)(?:;\s*(0x[0-9a-f]+))?`)

func compareOutput(pc uint64, data, out []byte) error {
	sc := bufio.NewScanner(bytes.NewReader(out))
	compared := 0
	for sc.Scan() {
		m := instructionLine.FindStringSubmatch(strings.ToLower(sc.Text()))
		if m == nil {
			continue
		}
		addr, err := strconv.ParseUint(m[1], 16, 64)
		if err != nil {
			return err
		}
		if addr != pc {
			return fmt.Errorf("expected instruction at %#x, got %#x", pc, addr)
		}
		size := len(strings.Fields(m[2]))
		inst, err := Decode(data, pc)
		if m[3] == ".word" {
			if err != errUnknown || size != 2 {
				return fmt.Errorf("%#x: got %q (%v), objdump .word", pc, inst.Text, err)
			}
		} else {
			ops := strings.TrimSpace(m[4])
			// Relative branches print ".+20 ; 0xe40". Compare the resolved target when available.
			if inst.HasTarget && (strings.HasPrefix(ops, ".+") || strings.HasPrefix(ops, ".-")) {
				ops = m[5]
			}
			if ops == "0" && (m[3] == "call" || m[3] == "jmp") {
				ops = "0x0"
			}
			want := strings.Join(strings.Fields(m[3]+" "+ops), " ")
			if err != nil || inst.Len != size || strings.ToLower(inst.Text) != want {
				return fmt.Errorf("%#x: got %q (%d bytes, %v), objdump %q (%d bytes)", pc, inst.Text, inst.Len, err, want, size)
			}
			compared++
		}
		pc += uint64(size)
		data = data[size:]
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if compared == 0 || len(data) != 0 {
		return fmt.Errorf("incomplete objdump output: %d instructions compared, %d bytes left", compared, len(data))
	}
	return nil
}

func TestCompareOutput(t *testing.T) {
	call := []byte{0x0e, 0x94, 0, 0}
	if err := compareOutput(0, call, []byte("0: 0e 94 00 00  call 0")); err != nil {
		t.Fatal(err)
	}
	for _, output := range []string{
		"", "0: 0e 94 00 00  jmp 0", "0: 0e 94  .word 0x940e\n2: 00 00  nop", "2: 0e 94 00 00  call 0",
		"10000000000000000: 0e 94 00 00  call 0", "0: 0e 94 00 00  call 0\n" + strings.Repeat("x", 1<<16),
	} {
		if err := compareOutput(0, call, []byte(output)); err == nil {
			t.Errorf("accepted %.80q", output)
		}
	}
}
