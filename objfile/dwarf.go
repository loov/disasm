package objfile

import (
	"cmp"
	"debug/dwarf"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// lines maps addresses to source positions, as DWARF records them for
// code the Go compiler didn't produce. The index holds unit address ranges, deferring
// line programs and declaration maps until lookup. Reader.SkipChildren
// can still traverse the whole tree of the last unit during indexing.
type lines struct {
	data  *dwarf.Data
	shift int64
	// units is sorted by lo; a unit with several ranges appears once
	// per range. Units with no address range go in unbounded and are
	// searched when nothing else covers an address.
	units     []unitRange
	unbounded []dwarf.Offset
	roots     []dwarf.Offset // unit offsets in debug_info order, including partial units

	mu    sync.Mutex
	cache map[dwarf.Offset]*unitLines
}

type unitRange struct {
	lo, hi uint64
	maxEnd uint64 // largest hi through this range in start-address order
	off    dwarf.Offset
}

// unitLines is one compilation unit's parsed line program.
type unitLines struct {
	rows    []lineRow
	files   []*dwarf.LineFile
	compDir string
	fixed   map[string]string
	// declared maps a function's entry address to the file it was
	// written in, which is not always the file its first instruction
	// belongs to: an inlined call can own the entry.
	declared map[uint64]string
}

type lineRow struct {
	addr, end uint64
	file      string
	line      int
}

// linesFromDWARF indexes the compilation units. shift is added to each
// address, for formats whose DWARF addresses are relative to something
// other than the addresses used elsewhere; wasm counts from the start
// of the code section. nil when there are no units.
func linesFromDWARF(data *dwarf.Data, shift int64) *lines {
	lines := &lines{data: data, shift: shift, cache: map[dwarf.Offset]*unitLines{}}
	reader := data.Reader()
	for {
		entry, err := reader.Next()
		if err != nil || entry == nil {
			break
		}
		lines.roots = append(lines.roots, entry.Offset)
		if entry.Tag != dwarf.TagCompileUnit && entry.Tag != dwarf.TagSkeletonUnit {
			reader.SkipChildren()
			continue
		}
		ranges, err := data.Ranges(entry)
		if err != nil {
			reader.SkipChildren()
			continue
		}
		if len(ranges) == 0 {
			lines.unbounded = append(lines.unbounded, entry.Offset)
		}
		for _, r := range ranges {
			lines.units = append(lines.units, unitRange{
				lo: uint64(int64(r[0]) + shift), hi: uint64(int64(r[1]) + shift), off: entry.Offset,
			})
		}
		reader.SkipChildren()
	}
	if len(lines.units) == 0 && len(lines.unbounded) == 0 {
		return nil
	}
	slices.SortFunc(lines.units, func(a, b unitRange) int { return cmp.Compare(a.lo, b.lo) })
	var end uint64
	for i, r := range lines.units {
		end = max(end, r.hi)
		lines.units[i].maxEnd = end
	}
	return lines
}

// unit parses the compilation unit at off, once.
func (lines *lines) unit(off dwarf.Offset) *unitLines {
	lines.mu.Lock()
	defer lines.mu.Unlock()
	if u := lines.cache[off]; u != nil && u.declared != nil {
		return u
	}
	reader := lines.data.Reader()
	reader.Seek(off)
	cu, err := reader.Next()
	if err != nil || cu == nil {
		return &unitLines{}
	}
	u := lines.readLines(cu)
	u.declared = map[uint64]string{}
	if !cu.Children {
		return u
	}
	for depth := 1; depth > 0; {
		entry, err := reader.Next()
		if err != nil || entry == nil || entry.Tag == dwarf.TagCompileUnit || entry.Tag == dwarf.TagPartialUnit || entry.Tag == dwarf.TagSkeletonUnit {
			break
		}
		if entry.Tag == 0 {
			depth--
			continue
		}
		if entry.Children {
			depth++
		}
		if entry.Tag != dwarf.TagSubprogram {
			continue
		}
		pc, ok := lines.entryPC(entry)
		if !ok {
			continue
		}
		if file := lines.declaration(entry, u); file != "" {
			u.declared[uint64(int64(pc)+lines.shift)] = file
		}
	}
	return u
}

// Read only the line program when another unit needs this file table.
// Following references must not recursively parse declarations.
func (lines *lines) readLines(cu *dwarf.Entry) *unitLines {
	if u := lines.cache[cu.Offset]; u != nil {
		return u
	}
	u := &unitLines{}
	lines.cache[cu.Offset] = u
	u.compDir, _ = cu.Val(dwarf.AttrCompDir).(string)
	u.fixed = map[string]string{}
	if lr, err := lines.data.LineReader(cu); err == nil && lr != nil {
		// Each row applies up to the next emitted address. Equal PCs
		// give the earlier row an empty range, even at end_sequence.
		var row, prev dwarf.LineEntry
		complete := 0
		for lr.Next(&row) == nil {
			if prev.File != nil && !prev.EndSequence && prev.Address < row.Address {
				u.rows = append(u.rows, lineRow{
					addr: uint64(int64(prev.Address) + lines.shift),
					end:  uint64(int64(row.Address) + lines.shift),
					file: u.fixName(prev.File.Name), line: prev.Line,
				})
			}
			if row.EndSequence {
				complete = len(u.rows)
			}
			prev = row
		}
		u.rows = u.rows[:complete]
		// DW_LNE_define_file can append files during iteration.
		u.files = lr.Files()
	}
	slices.SortStableFunc(u.rows, func(a, b lineRow) int { return cmp.Compare(a.addr, b.addr) })

	return u
}

func (u *unitLines) file(index int64) string {
	if index < 0 || index >= int64(len(u.files)) || u.files[index] == nil {
		return ""
	}
	return u.fixName(u.files[index].Name)
}

func (u *unitLines) fixName(name string) string {
	if out, ok := u.fixed[name]; ok {
		return out
	}
	out := unjoinCompDir(u.compDir, name)
	u.fixed[name] = out
	return out
}

func (lines *lines) declaration(entry *dwarf.Entry, u *unitLines) string {
	if index, ok := entry.Val(dwarf.AttrDeclFile).(int64); ok {
		return u.file(index)
	}
	reader := lines.data.Reader()
	seen := map[dwarf.Offset]bool{entry.Offset: true}
	queue := []*dwarf.Entry{entry}
	for len(queue) > 0 {
		e := queue[0]
		queue = queue[1:]
		for _, attr := range []dwarf.Attr{dwarf.AttrAbstractOrigin, dwarf.AttrSpecification} {
			ref, ok := e.Val(attr).(dwarf.Offset)
			if !ok || seen[ref] {
				continue
			}
			seen[ref] = true
			reader.Seek(ref)
			origin, err := reader.Next()
			if err != nil || origin == nil || origin.Tag != dwarf.TagSubprogram {
				continue
			}
			index, ok := origin.Val(dwarf.AttrDeclFile).(int64)
			if !ok {
				queue = append(queue, origin)
				continue
			}
			// DW_AT_decl_file is local to the unit defining the attribute.
			i, _ := slices.BinarySearch(lines.roots, origin.Offset)
			if i == 0 {
				continue
			}
			reader.Seek(lines.roots[i-1])
			if cu, err := reader.Next(); err == nil && cu != nil {
				return lines.readLines(cu).file(index)
			}
		}
	}
	return ""
}

func (lines *lines) entryPC(entry *dwarf.Entry) (uint64, bool) {
	if pc, ok := entry.Val(dwarf.AttrEntrypc).(uint64); ok {
		return pc, true
	}
	if pc, ok := entry.Val(dwarf.AttrLowpc).(uint64); ok {
		return pc, true
	}
	if entry.Val(dwarf.AttrRanges) != nil {
		if ranges, err := lines.data.Ranges(entry); err == nil {
			for _, r := range ranges {
				if r[0] < r[1] {
					return r[0], true
				}
			}
		}
	}
	return 0, false
}

// lookup finds the unit covering addr and calls f with it; the first
// unit for which f returns true wins. Unbounded units are tried last.
func (lines *lines) lookup(addr uint64, f func(*unitLines) bool) {
	// i is the first range starting after addr; ranges may nest across
	// units, so walk back through those starting at or before it.
	i, _ := slices.BinarySearchFunc(lines.units, addr, func(r unitRange, a uint64) int {
		if r.lo > a {
			return 1
		}
		return -1
	})
	for j := i - 1; j >= 0 && addr < lines.units[j].maxEnd; j-- {
		r := lines.units[j]
		if addr < r.hi && f(lines.unit(r.off)) {
			return
		}
	}
	for _, off := range lines.unbounded {
		if f(lines.unit(off)) {
			return
		}
	}
}

// DeclFile returns the file a function starting at addr was written in;
// empty when the debug info doesn't say.
func (lines *lines) DeclFile(addr uint64) (file string) {
	if lines == nil {
		return ""
	}
	lines.lookup(addr, func(u *unitLines) bool {
		file = u.declared[addr]
		return file != ""
	})
	return file
}

// At returns the source position covering addr; zero values when no row
// covers it.
func (lines *lines) At(addr uint64) (file string, line int) {
	if lines == nil {
		return "", 0
	}
	lines.lookup(addr, func(u *unitLines) bool {
		i, _ := slices.BinarySearchFunc(u.rows, addr, func(row lineRow, a uint64) int {
			if row.addr > a {
				return 1
			}
			return -1
		})
		if i == 0 || addr >= u.rows[i-1].end {
			return false
		}
		file, line = u.rows[i-1].file, u.rows[i-1].line
		return file != ""
	})
	return file, line
}

// unjoinCompDir undoes debug/dwarf joining an absolute file name onto
// the compilation directory. Its pathJoin documents that the name must
// be relative, but clang records absolute names, and DWARF says the
// directory is then ignored, so "/build/dir" + "/src/prog.c" arrives as
// "/build/dir/src/prog.c". The join is only undone when the path it
// produced is missing and the plain one is there, so a project that
// really does have that layout keeps working.
func unjoinCompDir(compDir, name string) string {
	for len(compDir) > 0 && os.IsPathSeparator(compDir[len(compDir)-1]) {
		compDir = compDir[:len(compDir)-1]
	}
	if compDir == "" || !strings.HasPrefix(name, compDir) ||
		len(name) == len(compDir) || !os.IsPathSeparator(name[len(compDir)]) {
		return name
	}
	if _, err := os.Stat(name); !errors.Is(err, fs.ErrNotExist) {
		return name
	}
	// A DOS-style join drops the drive from the name; put it back.
	absolute := filepath.VolumeName(compDir) + name[len(compDir):]
	if info, err := os.Stat(absolute); err != nil || !info.Mode().IsRegular() {
		return name
	}
	return absolute
}
