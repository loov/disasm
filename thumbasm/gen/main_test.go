package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const page = `<instructionsection>
<docvars><docvar key="instr-class" value="general"/></docvars>
<classes><iclass name="T1" isa="T32">
<regdiagram form="16"><box hibit="15"><c>1</c></box><box hibit="14" width="15" name="imm"><c colspan="15"/></box></regdiagram>
<encoding name="SRS_T1"><docvars><docvar key="mnemonic" value="SRS{IA}"/></docvars><asmtemplate>SRS{IA} SP</asmtemplate></encoding>
</iclass></classes></instructionsection>`

func TestGenerate(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "tables.go")
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0644); err != nil {
			t.Fatal(err)
		}
	}
	read := func() string {
		t.Helper()
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	write("tables.go", "keep")
	reject := func(err error) {
		t.Helper()
		if err == nil || read() != "keep" {
			t.Fatalf("expected rejection with original output preserved, error %v", err)
		}
	}
	reject(generate(filepath.Join(dir, "missing"), "general", out))
	reject(generate(dir, "general", out))
	reject(writeSource(out, []byte("package !")))
	for _, tc := range []struct{ old, new string }{
		{`form="16"`, `form="64"`},
		{`hibit="15"`, `hibit="16"`},
		{`hibit="14"`, `hibit="13"`},
		{`width="15"`, `width="0"`},
		{`<c>1</c>`, `<c>2</c>`},
		{`colspan="15"/>`, `colspan="15">1</c>`},
		{`value="SRS{IA}"`, `value=""`},
		{`SRS{IA} SP`, ` `},
		{`<classes>`, `<aliasto refiform="missing.xml"/><classes>`},
	} {
		t.Run(tc.new, func(t *testing.T) {
			write("instruction.xml", strings.Replace(page, tc.old, tc.new, 1))
			if err := generate(dir, "general", out); err == nil || read() != "keep" {
				t.Errorf("accepted bad XML or damaged output: %v", err)
			}
		})
	}
	write("instruction.xml", page)
	reject(generate(dir, "general,typo", out))
	reject(generate(dir, "general,", out))
	alias := strings.NewReplacer("general", "fpsimd", "SRS_T1", "Z_ALIAS_T1", "<classes>", `<aliasto refiform="instruction.xml"/><classes>`).Replace(page)
	write("alias.xml", strings.Replace(alias, `name="T1"`, `name="T2"`, 1))
	reject(generate(dir, "general,fpsimd", out))
	write("alias.xml", alias)
	if err := generate(dir, "general, fpsimd", out); err != nil {
		t.Fatal(err)
	}
	got := read()
	if !strings.Contains(got, `mnemonic: "SRS"`) || !strings.Contains(got, `name: "Z_ALIAS_T1"`) || !strings.Contains(got, `name: "SRS_T1"`) || strings.Index(got, "Z_ALIAS_T1") > strings.Index(got, "SRS_T1") {
		t.Fatal(got)
	}
}
