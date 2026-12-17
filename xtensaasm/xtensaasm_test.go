package xtensaasm

import (
	"bufio"
	"bytes"
	"debug/elf"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestDecode(t *testing.T) {
	tests := []struct {
		hex    string // objdump's big-endian spelling of the instruction word
		pc     uint64
		want   string
		target uint64
	}{
		{"004136", 0, "entry a1, 32", 0},
		{"090c", 0, "movi.n a9, 0", 0},
		{"098d", 0, "mov.n a8, a9", 0},
		{"0aa926", 0x40080997, "beqi a9, 12, 0x400809a5", 0x400809a5},
		{"a29a", 0, "add.n a10, a2, a9", 0},
		{"0aa8", 0, "l32i.n a10, a10, 0", 0},
		{"994b", 0, "addi.n a9, a9, 4", 0},
		{"f4a966", 0x400809a2, "bnei a9, 12, 0x4008099a", 0x4008099a},
		{"f01d", 0, "retw.n", 0},
		{"f00d", 0, "ret.n", 0},
		{"000080", 0, "ret", 0},
		{"000180", 0, "ret", 0},
		{"000190", 0, "retw", 0},
		{"f1e100", 0, "rfdo 1", 0},
		{"f1fea0", 0, "ldpte", 0},
		{"f1e110", 0, "rfdd", 0},
		{"f1e000", 0, "rfdo 0", 0},
		{"404010", 0, "ssai 16", 0},
		{"fa2d", 0, "break.n 10", 0},
		{"13e220", 0, "wsr.intset a2", 0},
		{"03e220", 0, "rsr.interrupt a2", 0},
		{"e32e70", 0, "rur.threadptr a2", 0},
		{"e32ff0", 0, "rur a2, 255", 0},
		{"f3e720", 0, "wur.threadptr a2", 0},
		{"00b920", 0, "all8 b2, b8:b9:b10:b11:b12:b13:b14:b15", 0},
		{"2a0000", 0, "mul.s f0, f0, f0", 0},
		{"ffffc5", 0, "call0 0x0", 0},
		{"ffff06", 0, "j 0x0", 0},
		{"ffff21", 4, "l32r a2, 0x0", 0},
		{"0020c0", 0, "memw", 0},
		{"002080", 0, "excw", 0},
		{"f4caa2", 0, "addi a10, a10, -12", 0},
		{"ee0b", 0, "addi.n a14, a14, -1", 0},
		{"85a730", 0, "extui a10, a3, 23, 9", 0},
		{"115880", 0, "slli a5, a8, 8", 0},
		{"213600", 0, "srai a3, a0, 6", 0},
		{"41f140", 0, "srli a15, a4, 1", 0},
		{"01a022", 0, "movi a2, 1", 0},
		{"060c", 0, "movi.n a6, 0", 0},
		{"012142", 0, "l32i a4, a1, 4", 0},
		{"145152", 0, "s16i a5, a1, 40", 0},
		{"0048b2", 0, "s8i a11, a8, 0", 0},
		{"097800", 0, "l32e a0, a8, -36", 0},
		{"fffc31", 0x4008000f, "l32r a3, 0x40080000", 0x40080000},
		{"03e620", 0, "rsr.ps a2", 0},
		{"13e620", 0, "wsr.ps a2", 0},
		{"034820", 0, "rsr.windowbase a2", 0},
		{"006340", 0, "rsil a4, 3", 0},
		{"007000", 0, "waiti 0", 0},
		{"004000", 0, "break 0, 0", 0},
		{"0008e0", 0, "callx8 a8", 0},
		{"000cc0", 0, "callx0 a12", 0},
		{"011dd5", 0x40080048, "call4 0x40081228", 0x40081228},
		{"faf045", 0x4008084c, "call0 0x4007b754", 0x4007b754},
		{"044b46", 0x4008004b, "j 0x4008117c", 0x4008117c},
		{"00f516", 0x40080225 - 0xf - 4, "beqz a5, 0x40080225", 0x40080225},
		{"f0bc", 0x400804b0, "beqz.n a0, 0x400804f3", 0x400804f3},
		{"fa18a7", 0x4008020d + 6 - 4, "beq a8, a10, 0x4008020d", 0x4008020d},
		{"f243f6", 0x40080b51 + 14 - 4, "bgeui a3, 4, 0x40080b51", 0x40080b51},
		{"020076", 0x40080bc3 - 2 - 4, "bf b0, 0x40080bc3", 0x40080bc3},
		{"008000", 0, "any4 b0, b0:b1:b2:b3", 0},
		{"0a8990", 0, "add.s f8, f9, f9", 0},
		{"cabc00", 0, "float.s f11, a12, 0", 0},
		{"9adc00", 0, "trunc.s a13, f12, 0", 0},
		{"030193", 0, "lsi f9, a1, 12", 0},
		{"0804e0", 0, "lsx f0, a4, a14", 0},
		{"faa840", 0, "rfr a10, f8", 0},
		{"fa9250", 0, "wfr f9, a2", 0},
		{"2b0890", 0, "oeq.s b0, f8, f9", 0},
		{"faf000", 0, "mov.s f15, f0", 0},
		{"d2a890", 0, "quos a10, a8, a9", 0},
		{"821600", 0, "mull a1, a6, a0", 0},
		{"40fc40", 0, "nsau a4, a12", 0},
		{"001c00", 0, "movsp a0, a12", 0},
		{"400900", 0, "ssr a9", 0},
		{"814430", 0, "src a4, a4, a3", 0},
		{"537570", 0, "max a7, a5, a7", 0},
		{"f00000", 0, "subx8 a0, a0, a0", 0},
		{"000000", 0, "ill", 0},
	}
	for _, test := range tests {
		code, err := hex.DecodeString(test.hex)
		if err != nil {
			t.Fatal(err)
		}
		slices.Reverse(code)
		inst, err := Decode(code, test.pc)
		if err != nil {
			t.Errorf("%s: %v", test.hex, err)
			continue
		}
		if inst.Text != test.want {
			t.Errorf("%s: got %q, want %q", test.hex, inst.Text, test.want)
		}
		if inst.Len != len(code) {
			t.Errorf("%s: Len = %d, want %d", test.hex, inst.Len, len(code))
		}
		target := test.target != 0 || strings.HasSuffix(test.want, " 0x0")
		branch := target && !strings.HasPrefix(test.want, "l32r ")
		call := strings.HasPrefix(test.want, "call")
		if inst.HasTarget != target || inst.Target != test.target || inst.Branch != branch || inst.Call != call {
			t.Errorf("%s: got %+v, want target %#x (present %v), branch %v, call %v", test.hex, inst, test.target, target, branch, call)
		}
	}
}

func TestDecodeErrors(t *testing.T) {
	for _, test := range []struct {
		code []byte
		err  error
		size int
	}{
		{nil, errShort, 0},
		{[]byte{8}, errShort, 0},
		{[]byte{0, 0}, errShort, 0},
		{[]byte{14, 0}, errUnknown, 0},
		{[]byte{0x0d, 0x10}, errUnknown, 2},
		{[]byte{4, 0, 0}, errUnknown, 3},
		{[]byte{0x20, 0x40, 0x40}, errUnknown, 3}, // reserved SSAI bits
	} {
		inst, err := Decode(test.code, 0)
		if err != test.err || inst.Len != test.size {
			t.Errorf("%x: got %v, length %d, want %v, length %d", test.code, err, inst.Len, test.err, test.size)
		}
	}
}

// TestCompareObjdump compares with GNU xtensa objdump on the ELF in
// XTENSAASM_ELF (OBJDUMP, default gobjdump). Development check.
func TestCompareObjdump(t *testing.T) {
	path := os.Getenv("XTENSAASM_ELF")
	if path == "" {
		t.Skip("XTENSAASM_ELF not set")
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
	compareObjdump(t, path, text.Addr, data, true)
}

func compareObjdump(t *testing.T, path string, base uint64, data []byte, allowData bool) int {
	t.Helper()
	objdump := os.Getenv("OBJDUMP")
	if objdump == "" {
		objdump = "gobjdump"
	}
	out, err := exec.Command(objdump, "-d", "-z", "-j", ".text", "--", path).CombinedOutput()
	if err != nil {
		t.Fatalf("objdump: %v\n%s", err, out)
	}
	compared, err := compareOutput(base, data, out, allowData)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d instructions compared", compared)
	return compared
}

var instructionLine = regexp.MustCompile(`^\s*([0-9a-f]+):\s+([0-9a-f]+)\s+(\S+)\s*(.*)$`)

func compareOutput(pc uint64, data, out []byte, allowData bool) (int, error) {
	sc := bufio.NewScanner(bytes.NewReader(out))
	compared := 0
	for sc.Scan() {
		m := instructionLine.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		addr, err := strconv.ParseUint(m[1], 16, 64)
		if err != nil {
			return 0, err
		}
		if addr != pc {
			return 0, fmt.Errorf("expected instruction at %#x, got %#x", pc, addr)
		}
		word, mn, ops := m[2], m[3], m[4]
		size := len(word) / 2
		if len(word)%2 != 0 || size > len(data) {
			return 0, fmt.Errorf("%#x: invalid instruction length for %s", pc, word)
		}
		code := data[:size]
		data = data[size:]
		pc += uint64(size)
		// Literal pools and padding can appear inside a real ELF's .text.
		if allowData && (mn == ".byte" && size == 1 || mn == "{" && code[0]&15 >= 14) {
			continue
		}
		inst, err := Decode(code, addr)
		if size != inst.Len {
			return 0, fmt.Errorf("%#x: %s decoded as %d bytes, want %d", addr, word, inst.Len, size)
		}
		// GNU also spells undefined instructions "excw".
		if mn == "excw" && word != "002080" {
			if err == errUnknown || knownExtension(inst) {
				continue
			}
			return 0, fmt.Errorf("%#x: %s decoded as %q, undefined in objdump", addr, word, inst.Text)
		}
		// MAC16 uses op0=4. Floating-point mul.s is implemented.
		if code[0]&15 == 4 && err == errUnknown && mac16(mn) {
			continue
		}
		ops, _, _ = strings.Cut(ops, " <")
		ops, _, _ = strings.Cut(ops, " (")
		if inst.HasTarget {
			// Only the final operand is an address. GNU may omit its 0x prefix.
			i := strings.LastIndexByte(ops, ' ') + 1
			target, parseErr := strconv.ParseUint(strings.TrimPrefix(ops[i:], "0x"), 16, 32)
			if parseErr != nil {
				return 0, parseErr
			}
			ops = ops[:i] + "0x" + strconv.FormatUint(target, 16)
		}
		want := strings.TrimSpace(mn + " " + ops)
		if err != nil || inst.Text != want {
			return 0, fmt.Errorf("%#x: %s decoded as %q (%v), objdump %q", addr, word, inst.Text, err, want)
		}
		compared++
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	if compared == 0 || len(data) != 0 {
		return 0, fmt.Errorf("incomplete objdump output: %d instructions compared, %d bytes left", compared, len(data))
	}
	return compared, nil
}

func mac16(mn string) bool {
	op, _, _ := strings.Cut(mn, ".")
	switch op {
	case "mul", "mula", "muls", "umul", "ldinc", "lddec":
		return mn != "mul.s"
	}
	return false
}

// GNU's default Xtensa configuration omits optional registers and RER.
// We also print numeric register operands for unrecognized register numbers.
func knownExtension(inst Inst) bool {
	mn, _, _ := strings.Cut(inst.Text, " ")
	switch mn {
	case "rer", "rsr", "wsr", "xsr", "rur", "wur",
		"rsr.atomctl", "rsr.mecr", "wsr.mecr", "xsr.meps", "rsr.intclear", "xsr.intclear":
		return true
	}
	return false
}

func TestCompareOutput(t *testing.T) {
	code, err := hex.DecodeString("e0080000400000002a80200006000021ffff")
	if err != nil {
		t.Fatal(err)
	}
	const output = `0: 0008e0 callx8 a8
3: 004000 break 0, 0
6: 2a0000 mul.s f0, f0, f0
9: 002080 excw
c: 000006 j 10 <label>
f: ffff21 l32r a2, c (0x1234)`
	if n, err := compareOutput(0, code, []byte(output), false); err != nil || n != 6 {
		t.Fatalf("compared %d instructions: %v", n, err)
	}
	for _, bad := range []string{
		"", output[:strings.LastIndexByte(output, '\n')], strings.Replace(output, "mul.s", "excw", 1),
		strings.Replace(output, "j 10", "j xyz", 1),
		strings.Replace(output, "3:", "4:", 1), strings.Replace(output, "0:", "10000000000000000:", 1),
		output + "\n" + strings.Repeat("x", 1<<16),
	} {
		if _, err := compareOutput(0, code, []byte(bad), false); err == nil {
			t.Errorf("accepted %.160q", bad)
		}
	}
}

func BenchmarkDecode(b *testing.B) {
	code := [][]byte{{0x0d, 0xf0}, {0x36, 0x41, 0}, {0x31, 0xfc, 0xff}, {0x30, 0x22, 0x10}, {0x26, 0xa9, 0x0a}, {0x8d, 0x09}}
	for b.Loop() {
		for _, ins := range code {
			if _, err := Decode(ins, 0x40080000); err != nil {
				b.Fatal(err)
			}
		}
	}
}
