package thumbasm

import (
	"bufio"
	"bytes"
	"context"
	"debug/elf"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestCompareObjdump decodes Thumb regions in .text of the ELF named by
// THUMBASM_ELF and compares against llvm-objdump (OBJDUMP, default
// /usr/bin/objdump, with OBJDUMP_TRIPLE selecting the target; set
// THUMBASM_STRICT_W to compare the .w qualifiers too). Skipped unless
// THUMBASM_ELF is set: it is the development check against a reference
// disassembler, e.g. on a TinyGo build for pico, pico2 or feather-m4.
func TestCompareObjdump(t *testing.T) {
	path := os.Getenv("THUMBASM_ELF")
	if path == "" {
		t.Skip("THUMBASM_ELF not set")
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
	syms, err := f.Symbols()
	if err != nil {
		t.Fatal(err)
	}
	index := elf.SectionIndex(slices.Index(f.Sections, text))
	maps := textMappings(syms, index, text.Addr, text.Addr+text.Size)
	ref := objdump(t, path, "thumbv7em-none-eabihf")
	total := 0
	for i, m := range maps {
		if m.kind != 't' {
			continue
		}
		end := text.Addr + text.Size
		if i+1 < len(maps) {
			end = maps[i+1].addr
		}
		var dec Decoder
		for pc := m.addr; pc < end; {
			inst, err := dec.Decode(data[pc-text.Addr:end-text.Addr], pc)
			row := ref[pc]
			if err := row.checkWidth(inst.Len); err != nil {
				t.Fatalf("%#x: %v", pc, err)
			}
			if row.known() {
				total++
				if err != nil {
					t.Errorf("%#x: %v, objdump %q", pc, err, row.text)
				} else if !matches(inst, row.text, pc) {
					t.Errorf("%#x: got %q, objdump %q", pc, inst.Text, row.text)
				}
			}
			pc += uint64(inst.Len)
		}
	}
	if total == 0 {
		t.Fatal("no Thumb instructions compared in .text")
	}
	t.Logf("%d instructions compared", total)
}

type mapping struct {
	addr uint64
	kind byte
}

func textMappings(syms []elf.Symbol, section elf.SectionIndex, start, end uint64) []mapping {
	var maps []mapping
	for _, s := range syms {
		if s.Section != section || s.Value < start || s.Value >= end {
			continue
		}
		// Some linkers append objects to .text without emitting a $d.
		if elf.ST_TYPE(s.Info) == elf.STT_OBJECT {
			maps = append(maps, mapping{s.Value, 'd'})
			continue
		}
		name := s.Name
		if len(name) < 2 || name[0] != '$' || !strings.ContainsRune("atd", rune(name[1])) || len(name) > 2 && name[2] != '.' {
			continue
		}
		maps = append(maps, mapping{s.Value, name[1]})
	}
	sort.SliceStable(maps, func(i, j int) bool { return maps[i].addr < maps[j].addr })
	return maps
}

type reference struct {
	width int
	text  string
}

func (r reference) known() bool { return !strings.HasPrefix(r.text, "<unknown>") }

func (r reference) checkWidth(width int) error {
	if r.width == 0 {
		return fmt.Errorf("missing objdump row")
	}
	if r.width != width {
		return fmt.Errorf("instruction width %d, objdump %d (%q)", width, r.width, r.text)
	}
	return nil
}

func objdump(t *testing.T, path, triple string) map[uint64]reference {
	t.Helper()
	bin := os.Getenv("OBJDUMP")
	if bin == "" {
		bin = "/usr/bin/objdump"
	}
	if custom := os.Getenv("OBJDUMP_TRIPLE"); custom != "" {
		triple = custom
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-d", "-z", "-j", ".text", "--triple="+triple, path)
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if ctx.Err() != nil {
		t.Fatal(ctx.Err())
	}
	if exit, ok := err.(*exec.ExitError); ok {
		t.Fatalf("objdump: %v: %s", err, exit.Stderr)
	}
	if err != nil {
		t.Fatal(err)
	}
	ref, err := parseObjdump(string(out))
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

// LLVM emits Thumb instruction bytes either individually or in halfwords.
var rxObjdumpLine = regexp.MustCompile(`(?i)^\s*([0-9a-f]+):\s+((?:[0-9a-f]{4}\s+){1,2}|(?:[0-9a-f]{2}\s+){2}(?:(?:[0-9a-f]{2}\s+){2})?)(.+)$`)

func parseObjdump(out string) (map[uint64]reference, error) {
	ref := map[uint64]reference{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		m := rxObjdumpLine.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		addr, err := strconv.ParseUint(m[1], 16, 64)
		if err != nil {
			return nil, err
		}
		if _, exists := ref[addr]; exists {
			return nil, fmt.Errorf("duplicate objdump row at %#x", addr)
		}
		width := len(strings.Join(strings.Fields(m[2]), "")) / 2
		text, _, _ := strings.Cut(m[3], "@")
		text, _, _ = strings.Cut(text, " <")
		ref[addr] = reference{width, strings.Join(strings.Fields(text), " ")}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(ref) == 0 {
		return nil, fmt.Errorf("no objdump instructions parsed")
	}
	return ref, nil
}

func matches(inst Inst, text string, pc uint64) bool {
	if inst.HasTarget {
		text = referenceText(text, pc)
	}
	return normalize(inst.Text) == normalize(text)
}

var rxLiteral = regexp.MustCompile(`\[pc(?:,\s*#(-?(?:0x[0-9a-f]+|[0-9]+)))?\]$`)

// Convert only literal offsets to absolute targets, preserving the
// instruction and all other operands for comparison.
func referenceText(text string, pc uint64) string {
	addr := func(prefix, offset string) string {
		var delta int64
		if offset != "" {
			v, err := strconv.ParseInt(offset, 0, 64)
			if err != nil {
				return text
			}
			delta = v
		}
		return prefix + fmt.Sprintf("%#x", uint32((pc+4)&^3+uint64(delta)))
	}
	if strings.HasPrefix(text, "adr") {
		if start, offset, ok := strings.Cut(text, "#"); ok {
			return addr(start, offset)
		}
	}
	if match := rxLiteral.FindStringSubmatch(text); match != nil {
		return addr(strings.TrimSuffix(text, match[0]), match[1])
	}
	return text
}

var rxNum = regexp.MustCompile(`#?-?(0x[0-9a-f]+|\d+)`)
var rxFloat = regexp.MustCompile(`#-?\d+\.\d+(e[-+]\d+)?`)
var rxRange = regexp.MustCompile(`\{([sd])(\d+)-[sd](\d+)\}`)

// normalize makes llvm-objdump and thumbasm spellings comparable: hex vs
// decimal immediates, the optional .w width qualifier, and whitespace.
func normalize(s string) string {
	s = strings.ToLower(s)
	// LLVM uses the long IA spelling and includes optional zero opc2.
	s = strings.Replace(s, "srsia ", "srs ", 1)
	s = strings.Replace(s, "rfeia ", "rfe ", 1)
	if strings.HasPrefix(s, "mcr ") || strings.HasPrefix(s, "mrc ") {
		s = strings.TrimSuffix(strings.TrimSuffix(s, ", #0x0"), ", #0")
	}
	if os.Getenv("THUMBASM_STRICT_W") == "" {
		s = strings.ReplaceAll(s, ".w", "")
		s = strings.ReplaceAll(s, ".n", "")
	}
	s = strings.ReplaceAll(s, ", #-0]", "]") // [rn, #0] and [rn, #-0] are [rn]
	s = strings.ReplaceAll(s, ", #0]", "]")
	s = rxFloat.ReplaceAllStringFunc(s, func(m string) string {
		v, err := strconv.ParseFloat(m[1:], 64)
		if err != nil {
			return m
		}
		return "#" + strconv.FormatFloat(v, 'g', -1, 64)
	})
	s = rxRange.ReplaceAllStringFunc(s, func(m string) string {
		sub := rxRange.FindStringSubmatch(m)
		lo, _ := strconv.Atoi(sub[2])
		hi, _ := strconv.Atoi(sub[3])
		var names []string
		for i := lo; i <= hi; i++ {
			names = append(names, fmt.Sprintf("%s%d", sub[1], i))
		}
		return "{" + strings.Join(names, ", ") + "}"
	})
	s = rxNum.ReplaceAllStringFunc(s, func(m string) string {
		neg := strings.Contains(m, "-")
		m = strings.TrimLeft(m, "#-")
		v, err := strconv.ParseInt(m, 0, 64)
		if err != nil {
			return m
		}
		if neg {
			v = -v
		}
		return fmt.Sprint(v)
	})
	s = strings.ReplaceAll(s, ",", " ")
	fields := strings.Fields(s)
	// VORR with identical sources is VMOV. VEXT may use an offset
	// counted in elements of any size. Compare it in bytes.
	if len(fields) == 4 && fields[0] == "vorr" && fields[2] == fields[3] {
		return "vmov " + fields[1] + " " + fields[2]
	}
	if len(fields) == 5 && strings.HasPrefix(fields[0], "vext.") {
		size, err := strconv.Atoi(fields[0][5:])
		index, idxErr := strconv.Atoi(fields[4])
		if err == nil && idxErr == nil && size%8 == 0 {
			fields[0] = "vext.8"
			fields[4] = strconv.Itoa(index * (size / 8))
		}
	}
	return strings.Join(fields, " ")
}

func TestReference(t *testing.T) {
	ref, err := parseObjdump("1000: 00 bf nop\n1002: f8df 1004 ldr.w r1, [pc, #4] @ target\n1006: 00 f0 00 f8 bl 0x100a <sym>\n100a: a101 adr r1, #4\n100c: bf00 nop\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		pc    uint64
		width int
		text  string
	}{
		{0x1000, 2, "nop"}, {0x1002, 4, "ldr.w r1, 0x1008"}, {0x1006, 4, "bl 0x100a"}, {0x100a, 2, "adr r1, 0x1010"}, {0x100c, 2, "nop"},
	} {
		row := ref[test.pc]
		if row.width != test.width || normalize(referenceText(row.text, test.pc)) != normalize(test.text) {
			t.Errorf("%#x: %+v", test.pc, row)
		}
	}
	if ref[0x1000].checkWidth(4) == nil || ref[0x1010].checkWidth(2) == nil {
		t.Error("wrong width or missing row accepted")
	}
	for _, bad := range []string{"ldr.w r2, 0x1008", "ldr.w r1, 0x100a", "ldrb.w r1, 0x1008"} {
		if matches(Inst{HasTarget: true, Text: bad}, ref[0x1002].text, 0x1002) {
			t.Errorf("accepted incorrect literal %q", bad)
		}
	}
	if _, err := parseObjdump(strings.Repeat("x", 70000)); err == nil {
		t.Error("oversized line accepted")
	}
	if _, err := parseObjdump("no instructions"); err == nil {
		t.Error("empty disassembly accepted")
	}
	if _, err := parseObjdump("0: bf00 nop\n0: 0000 movs r0, r0"); err == nil {
		t.Error("duplicate address accepted")
	}
}

func TestThumbMappings(t *testing.T) {
	syms := []elf.Symbol{
		{Name: "$", Section: 1}, {Name: "$tmp", Section: 1}, {Name: "$t", Section: 2},
		{Name: "$d", Section: 1, Value: 2}, {Name: "$t.1", Section: 1, Value: 2},
		{Name: "$a", Section: 1, Value: 1}, {Name: "$d", Section: 1, Value: 4},
		{Name: "pool", Section: 1, Value: 3, Info: byte(elf.STT_OBJECT)},
	}
	got := textMappings(syms, 1, 0, 4)
	if !slices.Equal(got, []mapping{{1, 'a'}, {2, 'd'}, {2, 't'}, {3, 'd'}}) {
		t.Errorf("got %+v", got)
	}
}

func TestMinimalELF(t *testing.T) {
	for _, size := range []int{2, 4} {
		f, err := elf.NewFile(bytes.NewReader(minimalELF(make([]byte, size), 0x10000)))
		if err != nil {
			t.Fatal(err)
		}
		sec := f.Section(".symtab")
		if sec.Offset%sec.Addralign != 0 || sec.Info != 2 {
			t.Errorf("bad symbol table: %+v", sec.SectionHeader)
		}
	}
}
