package objfile

import "testing"

func TestSymbolExtents(t *testing.T) {
	b := new(Binary)
	b.addText(0, make([]byte, 32))
	b.addRange(0, 32)
	b.addSym("text", 0, 16, symText)
	b.addSym("end", 4, 0, symText)
	b.addSym("end", 4, 2, symData)
	b.addSym("end", 4, 3, symText)
	b.addSym("runtime.text.2", 8, 0, symText)
	b.addSym("", 9, 1, symText)
	b.addSym("too-long", 30, 3, symText)
	b.addSym("gap", 42, 0, symData)
	b.addRange(80, 16)
	b.addSym("next", 80, 0, symData)
	b.finish()
	if len(b.Funcs) != 2 || b.Func("text") == nil || b.Func("end") == nil {
		t.Errorf("functions %v", b.Funcs)
	}
	if name, _ := b.Lookup(12); name != "text" {
		t.Errorf("outer symbol = %q", name)
	}
	if name, _, _ := b.DataSym(50); name != "" {
		t.Errorf("gap resolved to %q", name)
	}
	if name, _, _ := b.DataSym(5); name != "end" {
		t.Errorf("data alias = %q", name)
	}
}
func TestFinalAddress(t *testing.T) {
	const last = ^uint64(0)
	b := new(Binary)
	b.addText(last-3, make([]byte, 4))
	b.addRange(last-3, 4)
	b.addSym("max", last-2, 3, symText)
	b.addSym("overlap", last-2, 1, symText)
	b.addSym("inner", last-1, 1, symText)
	b.finish()
	if !b.Contains(last) || b.Contains(0) {
		t.Error("wrong section at address boundary")
	}
	if name, _ := b.Lookup(last); name != "max" {
		t.Errorf("last symbol %q", name)
	}
	if f := b.Func("max"); f == nil || len(f.Code()) != 3 {
		t.Errorf("bad extent %+v", f)
	}
}
func TestDemangleSpecialPrefixes(t *testing.T) {
	for _, name := range []string{"___Z3foov_block_invoke", "_GLOBAL__I__Z3foov", "__alloc_token_1__Z3foov"} {
		if Demangle(name) == name {
			t.Errorf("missed %s", name)
		}
	}
}
