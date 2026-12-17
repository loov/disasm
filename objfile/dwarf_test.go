package objfile

import (
	"debug/dwarf"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestUnjoinCompDir(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "prog.c")
	if err := os.WriteFile(real, []byte("int main(){}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// What debug/dwarf hands over for an absolute name recorded with a
	// compilation directory: the two pasted together, with the drive
	// dropped from the name on DOS-style paths.
	joined := filepath.Join(dir, "build") + real[len(filepath.VolumeName(real)):]
	if got := unjoinCompDir(filepath.Join(dir, "build"), joined); got != real {
		t.Errorf("unjoinCompDir(joined) = %q, want %q", got, real)
	}
	build := filepath.Join(dir, "build")
	if got := unjoinCompDir(build+string(filepath.Separator), joined); got != real {
		t.Errorf("trailing separator: got %q, want %q", got, real)
	}
	if path := filepath.Dir(joined); unjoinCompDir(build, path) != path {
		t.Error("replaced a missing source path with a directory")
	}
	// A regular file in place of a directory yields ENOTDIR.
	if err := os.WriteFile(build, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(joined); !os.IsNotExist(err) {
		if got := unjoinCompDir(build, joined); got != joined {
			t.Errorf("rewrote path after a stat error: %q", got)
		}
	}
	if err := os.Remove(build); err != nil {
		t.Fatal(err)
	}
	// A name that really is under the compilation directory is left be.
	if got := unjoinCompDir(dir, real); got != real {
		t.Errorf("unjoinCompDir(real) = %q, want it unchanged", got)
	}
	// Nothing to check against on disk: keep what dwarf gave.
	missing := joined + ".missing"
	if got := unjoinCompDir(filepath.Join(dir, "build"), missing); got != missing {
		t.Errorf("unjoinCompDir(missing) = %q, want it unchanged", got)
	}
}

func TestDemangle(t *testing.T) {
	for _, test := range []struct{ in, want string }{
		{"_Z8sum_intsRKSt6vectorIlSaIlEE", "sum_ints(std::vector<long, std::allocator<long> > const&)"},
		{"_ZN3foo3barEi", "foo::bar(int)"},
		// Rust, in both of its mangling schemes.
		{"_ZN4prog8sum_ints17h8ff3155123bef508E", "prog::sum_ints"},
		{"_RNvCshN3ET9YTcYm_4prog8sum_ints", "prog::sum_ints"},
		// Not mangled: Go, C and assembly symbols pass through.
		{"main.sumInts", "main.sumInts"},
		{"sum_ints", "sum_ints"},
		{"_main", "_main"},
		// Mangled-looking but not decodable.
		{"_Znope", "_Znope"},
	} {
		if got := Demangle(test.in); got != test.want {
			t.Errorf("Demangle(%q) = %q, want %q", test.in, got, test.want)
		}
	}
}

// dwarfRecord prefixes a DWARF32 unit or line program with its length.
func dwarfRecord(body []byte) []byte {
	return append(binary.LittleEndian.AppendUint32(nil, uint32(len(body))), body...)
}

func dwarfUnit(entries ...byte) []byte {
	return dwarfRecord(append([]byte{4, 0, 0, 0, 0, 0, 4}, entries...))
}

func dwarfProgram(file string, ops ...byte) []byte {
	header := []byte{1, 1, 1, 0, 1, 5, 0, 1, 1, 1, 0} // DWARF4, standard opcodes 1..4, no directories
	header = append(header, file...)
	header = append(header, 0, 0, 0, 0, 0)
	line := binary.LittleEndian.AppendUint32([]byte{4, 0}, uint32(len(header)))
	return dwarfRecord(append(append(line, header...), ops...))
}

func dwarfBinary(t testing.TB, info, line, ranges []byte) *Binary {
	t.Helper()
	abbrev := []byte{
		1, 0x11, 1, 0x10, 0x17, 0, 0, // compile_unit(stmt_list), children
		2, 0x4a, 0, 0x10, 0x17, 0, 0, // skeleton_unit(stmt_list)
		3, 0x2e, 0, 0x11, 1, 0x3a, 0x0b, 0, 0, // subprogram(low_pc, decl_file)
		4, 0x11, 0, 0x10, 0x17, 0x55, 0x17, 0, 0, // compile_unit(stmt_list, ranges)
		5, 0x11, 0, 0x10, 0x17, 0x11, 1, 0x12, 1, 0, 0, // compile_unit(stmt_list, low_pc, high_pc)
		6, 0x3c, 1, 0x10, 0x17, 0, 0, // partial_unit(stmt_list), children
		7, 0x0b, 1, 0, 0, // lexical_block, children
		8, 0x2e, 0, 0x52, 1, 0x3a, 0x0b, 0, 0, // subprogram(entry_pc,decl_file)
		9, 0x2e, 0, 0x55, 0x17, 0x3a, 0x0b, 0, 0, // subprogram(ranges,decl_file)
		10, 0x2e, 0, 0x11, 1, 0x3a, 7, 0, 0, // subprogram(low_pc,64-bit decl_file)
		11, 0x11, 0, 0x10, 0x17, 0, 0, // compile_unit(stmt_list), no children
		12, 0x2e, 0, 0x11, 1, 0x31, 0x10, 0, 0, // subprogram(low_pc, abstract_origin)
		13, 0x2e, 0, 0x47, 0x10, 0, 0, // subprogram(specification)
		14, 0x2e, 0, 0x3a, 0x0b, 0, 0, // subprogram(decl_file)
		0,
	}
	d, err := dwarf.New(abbrev, nil, nil, info, line, nil, ranges, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &Binary{dwarf: func() (*dwarf.Data, error) { return d, nil }}
}

func TestDWARFSequences(t *testing.T) {
	line := dwarfProgram("x.c",
		3, 9, 1, 3, 0x78, 1, // two rows at 0, lines 10 then 2
		2, 4, 1, 0, 1, 1, // zero-length row and end_sequence at 4
		2, 8, 1, 2, 2, 0, 1, 1, // [8,10)
		2, 10, 3, 4, 1, 2, 2, 0, 1, 1, // [10,12)
		2, 14, 1, 2, 1, 1, 0, 5, 2, // truncated set_address within unfinished sequence
	)
	for name, info := range map[string][]byte{
		"compile":  dwarfUnit(1, 0, 0, 0, 0, 0),
		"skeleton": dwarfRecord([]byte{5, 0, 4, 4, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0}),
	} {
		t.Run(name, func(t *testing.T) {
			b := dwarfBinary(t, info, line, nil)
			for pc, want := range map[uint64]int{0: 2, 3: 2, 4: 0, 7: 0, 8: 1, 10: 5, 12: 0, 14: 0, 20: 0} {
				file, line := b.PCToLine(pc)
				if line != want || (want == 0) != (file == "") {
					t.Errorf("pc %d: %s:%d, want line %d", pc, file, line, want)
				}
			}
		})
	}
}

func TestDWARFDefineFile(t *testing.T) {
	b := dwarfBinary(t, dwarfUnit(1, 0, 0, 0, 0, 3, 7, 0, 0, 0, 2, 0),
		dwarfProgram("x.c", 0, 8, 3, 'y', '.', 'c', 0, 0, 0, 0), nil)
	if file := b.FuncFile(7); file != "y.c" {
		t.Errorf("declared in %q, want y.c", file)
	}
}

func TestDWARFUnitRanges(t *testing.T) {
	line := dwarfProgram("x.c", 1, 2, 20, 0, 1, 1)
	broken := dwarfUnit(4, 0, 0, 0, 0, 32, 0, 0, 0)
	b := dwarfBinary(t, broken, line, []byte{0})
	if file, _ := b.PCToLine(2); file != "" {
		t.Errorf("used bad ranges for %q", file)
	}
	// [4,8) nests within [1,16). The lookup after the inner range must
	// still find the outer unit.
	info := append(dwarfUnit(5, 0, 0, 0, 0, 1, 0, 0, 0, 16, 0, 0, 0), dwarfUnit(5, byte(len(line)), 0, 0, 0, 4, 0, 0, 0, 8, 0, 0, 0)...)
	b = dwarfBinary(t, info, append(line, dwarfProgram("y.c", 1, 2, 20, 0, 1, 1)...), nil)
	for pc, want := range map[uint64]string{0: "", 2: "x.c", 4: "y.c", 8: "x.c", 16: ""} {
		if file, _ := b.PCToLine(pc); file != want {
			t.Errorf("pc %d: got %q want %q", pc, file, want)
		}
	}
}

func BenchmarkDWARFDisjoint(b *testing.B) {
	var ranges []byte
	for i := range uint32(100000) {
		ranges = binary.LittleEndian.AppendUint32(ranges, i*2)
		ranges = binary.LittleEndian.AppendUint32(ranges, i*2+1)
	}
	ranges = binary.LittleEndian.AppendUint64(ranges, 0)
	tab := dwarfBinary(b, dwarfUnit(4, 0, 0, 0, 0, 0, 0, 0, 0), nil, ranges).lineTable()
	if tab == nil || len(tab.units) != 100000 {
		b.Fatal("missing DWARF ranges")
	}
	for b.Loop() {
		tab.At(199999)
	}
}

func TestDWARFDeclarations(t *testing.T) {
	info := dwarfUnit(1, 0, 0, 0, 0,
		7, 3, 0, 0, 0, 0, 1, 0, // nested function at zero
		8, 4, 0, 0, 0, 1, // entry_pc only
		9, 0, 0, 0, 0, 1, // range list
		10, 12, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, // decl_file wraps to 1 if narrowed
		0)
	partial := dwarfUnit(6, 0, 0, 0, 0, 3, 16, 0, 0, 0, 1, 0)
	line := dwarfProgram("x.c")
	ranges := []byte{8, 0, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	b := dwarfBinary(t, append(info, partial...), line, ranges)
	for pc, want := range map[uint64]string{0: "x.c", 4: "x.c", 8: "x.c", 12: "", 16: ""} {
		if file := b.FuncFile(pc); file != want {
			t.Errorf("pc %d: got %q want %q", pc, file, want)
		}
	}
	childless := dwarfBinary(t, append(dwarfUnit(11, 0, 0, 0, 0), partial...), line, nil)
	if file := childless.FuncFile(16); file != "" {
		t.Errorf("childless unit claimed %q", file)
	}
}

func TestDWARFInheritedDeclaration(t *testing.T) {
	line := dwarfProgram("x.c")
	// The first unit starts its children at offset 16. The concrete
	// definition at PC 5 has an origin referring to a different unit.
	info := dwarfUnit(1, 0, 0, 0, 0,
		12, 5, 0, 0, 0, 25, 0, 0, 0,
		13, 0, 0, 0, 0,
		12, 7, 0, 0, 0, 30, 0, 0, 0, // self-reference
		0)
	binary.LittleEndian.PutUint32(info[26:], uint32(len(info)+16))
	info = append(info, dwarfUnit(6, byte(len(line)), 0, 0, 0, 14, 1, 0)...)
	b := dwarfBinary(t, info, append(line, dwarfProgram("y.c")...), nil)
	if file := b.FuncFile(5); file != "y.c" {
		t.Errorf("inherited %q, want y.c", file)
	}
	if file := b.FuncFile(7); file != "" {
		t.Errorf("cycle resolved to %q", file)
	}
}
