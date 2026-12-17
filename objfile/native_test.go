package objfile

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

func nativeBinary(t *testing.T, arch string, addr uint64, bytes string) *Binary {
	t.Helper()
	code, err := hex.DecodeString(bytes)
	if err != nil {
		t.Fatal(err)
	}
	b := &Binary{Arch: arch, byteOrder: binary.BigEndian}
	b.addText(addr, code)
	b.addRange(addr, uint64(len(code)))
	b.Funcs = []Func{{Addr: addr, Size: uint64(len(code)), bin: b}}
	return b
}

func decodeNative(t *testing.T, b *Binary) []Inst {
	t.Helper()
	insts, err := b.Disassemble(&b.Funcs[0])
	if err != nil {
		t.Fatal(err)
	}
	addr := b.Funcs[0].Addr
	for _, in := range insts {
		if addr != in.Addr || in.Len <= 0 {
			t.Fatalf("invalid instruction sequence: %+v", insts)
		}
		addr += uint64(in.Len)
	}
	if addr-b.Funcs[0].Addr != uint64(len(b.Funcs[0].Code())) {
		t.Fatalf("wrong length: %+v", insts)
	}
	return insts
}

func TestARMMappingScope(t *testing.T) {
	for _, thumb := range []bool{false, true} {
		b := nativeBinary(t, "arm", 0x1000, "7047")
		b.addText(0x800, []byte{0, 0, 0, 0})
		b.sortText()
		var arm armRegionsBuilder
		arm.addMapping("$d", 0x800)
		if thumb {
			arm.addFunc(0x1001)
		}
		b.arm32 = arm.regions()
		got := decodeNative(t, b)
		if len(got) != 1 || thumb && got[0].Op != "BX" || !thumb && !strings.HasPrefix(got[0].GNU, ".byte ") {
			t.Errorf("Thumb symbol=%t: %+v", thumb, got)
		}
	}
}

func TestARMRegionTail(t *testing.T) {
	b := nativeBinary(t, "arm", 0x1000, "12347047")
	var arm armRegionsBuilder
	arm.addMapping("$a", 0x1000)
	arm.addMapping("$t", 0x1002)
	b.arm32 = arm.regions()
	got := decodeNative(t, b)
	if len(got) != 2 || got[0].Len != 2 || got[0].Op != "" || got[1].Op != "BX" {
		t.Errorf("region boundary lost: %+v", got)
	}
}

func TestARMInferredPool(t *testing.T) {
	b := nativeBinary(t, "arm", 0x1000, "00009fe51eff2fe140120b007047")
	var arm armRegionsBuilder
	arm.addFunc(0x1000)
	arm.addFunc(0x100d)
	b.arm32 = arm.regions()
	got := decodeNative(t, b)
	if len(got) != 4 || got[2].GNU != ".word 0x000b1240" || got[3].Op != "BX" {
		t.Errorf("inferred pool lost: %+v", got)
	}
}

func TestARMPoolWordResemblingLoad(t *testing.T) {
	b := nativeBinary(t, "arm", 0x1000, "00009fe51eff2fe110001fe5")
	got := decodeNative(t, b)
	if len(got) != 3 || got[0].Op != "LDR" || got[2].GNU != ".word 0xe51f0010" {
		t.Errorf("pool word mistaken for LDR: %+v", got)
	}
}

func TestNativeReferences(t *testing.T) {
	for _, tc := range []struct {
		arch string
		code string
		ref  uint64
	}{
		{"amd64", "488d0500000000", 0x100b},         // LEA 0(RIP)
		{"arm64", "00000090", 0x1000},               // ADRP, page of current PC
		{"arm", "00009fe51eff2fe104100000", 0x100c}, // LDR literal containing another mapped address
		{"arm", "0048", 0x1008},                     // Thumb LDR
		{"xtensa", "21ffff", 0x1000},                // L32R
		{"loong64", "3ffcff43", 0x1000},             // BEQZ backwards
		{"ppc64", "48001002", 0x1000},               // BA
		{"ppc64", "48001003", 0x1000},               // BLA
	} {
		t.Run(tc.arch+"/"+tc.code, func(t *testing.T) {
			b := nativeBinary(t, tc.arch, 0x1004, tc.code)
			b.addRange(0x1000, 0x100)
			b.addSym("target", tc.ref, 1, symData)
			b.addSym("caller", 0x1004, b.Funcs[0].Size, symText)
			b.finish()
			if tc.code == "0048" {
				var arm armRegionsBuilder
				arm.addFunc(0x1005)
				b.arm32 = arm.regions()
			}
			got := decodeNative(t, b)[0]
			if !got.HasRef || got.Ref != tc.ref || !strings.Contains(got.GNU, "<target>") {
				t.Errorf("want reference to %#x <target>, got %+v", tc.ref, got)
			}
		})
	}
}

func TestNativeUnresolved(t *testing.T) {
	for arch, code := range map[string]string{"arm": "00e0", "avr": "01c0", "xtensa": "060000", "amd64": "e80000000090"} {
		b := nativeBinary(t, arch, 0x1000, code)
		if arch == "arm" {
			var arm armRegionsBuilder
			arm.addFunc(0x1001)
			b.arm32 = arm.regions()
		}
		if arch == "amd64" {
			b.NoLayout = true
			b.addSym("caller", 0x1000, 6, symText)
			b.finish()
		}
		got := decodeNative(t, b)[0]
		if got.HasRef || got.Ref != 0 || strings.Contains(got.GNU, "caller") || strings.Contains(got.Text, "caller") {
			t.Errorf("spurious %s reference: %+v", arch, got)
		}
	}
}

func TestReferenceToZero(t *testing.T) {
	b := nativeBinary(t, "amd64", 0, "ebfe90") // JMP 0, NOP
	got := decodeNative(t, b)
	if len(got) != 2 || !got[0].HasRef || got[0].Ref != 0 || got[1].HasRef {
		t.Errorf("reference to zero lost: %+v", got)
	}
}

func TestNativeCalls(t *testing.T) {
	for arch, codes := range map[string][]string{
		"arm":     {"0000001b", "30ff2f01"}, // BL.NE BLX.EQ
		"386":     {"9a000000000000"},       // far CALL
		"ppc64":   {"48000003", "42800001", "42800003", "4e800021", "4e800421", "4e800461"},
		"s390x":   {"a7e50000", "4de01000", "45e01000", "05e1", "0de1", "c0e500000000"},
		"riscv64": {"e7820000", "ef020000"}, // JALR and JAL with alternate link
		"loong64": {"2200004c"},             // JIRL R2,R1,0
	} {
		for _, code := range codes {
			got := decodeNative(t, nativeBinary(t, arch, 0x1000, code))[0]
			if !got.Call {
				t.Errorf("%s %s missed call: %+v", arch, code, got)
			}
		}
	}
	for arch, codes := range map[string][]string{
		"arm":     {"0000001a", "10ff2f01"},
		"ppc64":   {"4e800020"},
		"s390x":   {"05e0", "0de0"}, // save current PC without branching
		"riscv64": {"67800000", "6f000000"},
		"loong64": {"2000004c"},
	} {
		for _, code := range codes {
			got := decodeNative(t, nativeBinary(t, arch, 0x1000, code))[0]
			if got.Call || got.Op == "" {
				t.Errorf("%s %s want noncall: %+v", arch, code, got)
			}
		}
	}
}

func TestNativeUnknownWidth(t *testing.T) {
	for arch, tests := range map[string][]string{
		"ppc64":   {"0400000000000000", "00000000"},
		"riscv64": {"0b000000"},
		"s390x":   {"52000000", "cc0000000000"},
	} {
		for _, code := range tests {
			got := decodeNative(t, nativeBinary(t, arch, 0x1000, code))
			if len(got) != 1 || got[0].Op != "" || strings.Count(got[0].GNU, ", ") != len(code)/2-1 || strings.Count(got[0].Text, ", ") != len(code)/2-1 {
				t.Errorf("%s %s want one byte list: %+v", arch, code, got)
			}
		}
	}
}

func TestS390xShort(t *testing.T) {
	for _, code := range []string{"40", "4000", "400000", "c0", "c000", "c00000", "c0000000", "c000000000"} {
		got := decodeNative(t, nativeBinary(t, "s390x", 0x1000, code))
		if len(got) != 1 || got[0].Op != "" {
			t.Errorf("truncated %s: %+v", code, got)
		}
	}
}

func TestRV32Compressed(t *testing.T) {
	for code, want := range map[string]string{
		"0060": "flw f8,0(x8)",
		"64e0": "fsw f9,68(x8)",
		"0260": "flw f0,0(x2)",
		"867f": "flw f31,96(x2)",
		"06e2": "fsw f1,4(x2)",
	} {
		got := decodeNative(t, nativeBinary(t, "riscv32", 0x1000, code))[0]
		if got.GNU != want {
			t.Errorf("%s want %s, got %+v", code, want, got)
		}
	}
	for _, code := range []string{"019c", "219c", "8210", "0190", "0194"} {
		got := decodeNative(t, nativeBinary(t, "riscv32", 0x1000, code))[0]
		if got.Op != "" {
			t.Errorf("%s is RV64-only: %+v", code, got)
		}
	}
}

func TestNativeConcurrent(t *testing.T) {
	for arch, code := range map[string]string{
		"arm": "1eff2fe1", "arm64": "00000090", "avr": "ffcf", "xtensa": "0df0", "loong64": "3ffcff43",
		"riscv32": "0060", "riscv64": "e7820000", "s390x": "05e1", "ppc64": "4e800021", "amd64": "90",
	} {
		b := nativeBinary(t, arch, 0x1000, code)
		for range 4 {
			t.Run(arch, func(t *testing.T) {
				t.Parallel()
				for range 10 {
					if got := decodeNative(t, b); len(got) != 1 || got[0].Op == "" {
						t.Fatalf("invalid decode: %+v", got)
					}
				}
			})
		}
	}
}

func TestARMRegionAtAddressLimit(t *testing.T) {
	var arm armRegionsBuilder
	arm.addMapping("$t", ^uint64(1))
	regions, mapped := arm.regions().section(&textSection{addr: ^uint64(1), data: []byte{0x70, 0x47}})
	if len(regions) != 1 || !mapped {
		t.Fatal("lost final mapping")
	}
}

func TestXtensaLiteralBoundaries(t *testing.T) {
	for _, tc := range []struct {
		code  string
		first string
	}{
		{"0df0000000000000", "RET.N"}, // ILL would cross into the literal
		{"3df00df031ffff00", "NOP.N"}, // the literal looks like another L32R
	} {
		b := nativeBinary(t, "xtensa", 0x1000, tc.code)
		b.Funcs = append(b.Funcs, Func{Addr: 0x1008, Size: 3, bin: b, code: []byte{0x21, 0xff, 0xff}})
		got := decodeNative(t, b)
		if !strings.HasPrefix(got[len(got)-1].GNU, ".word ") || got[len(got)-1].Addr != 0x1004 || got[0].Op != tc.first {
			t.Errorf("%s pool boundary: %+v", tc.code, got)
		}
	}
}

func TestXtensaLiteralResync(t *testing.T) {
	b := nativeBinary(t, "xtensa", 0x1000, "0000002121ffff0df0")
	got := decodeNative(t, b)
	if len(got) != 3 || got[0].Len != 4 || got[1].Op != "L32R" || got[2].Op != "RET.N" {
		t.Errorf("lost alignment at literal: %+v", got)
	}
}

func TestXtensaProperties(t *testing.T) {
	b := nativeBinary(t, "xtensa", 0x1000, "3df00df031ffff00")
	b.loadXtensaProps([]byte{
		0, 16, 0, 0, 4, 0, 0, 0, 2, 0, 0, 0, // instructions
		4, 16, 0, 0, 4, 0, 0, 0, 1, 1, 0, 0, // literal with NO_TRANSFORM
		0, 16, 0, 0, 0xff, 0xff, 0xff, 0xff, 1, 0, 0, 0, // outside section
		0, 16, 0, 0, // truncated
	})
	got := decodeNative(t, b)
	if len(got) != 3 || got[0].Op != "NOP.N" || got[2].GNU != ".word 0x00ffff31" {
		t.Errorf("ignored .xt.prop: %+v", got)
	}
}

func TestThumbUnknownWide(t *testing.T) {
	b := nativeBinary(t, "arm", 0x1000, "00ec10f07047")
	var arm armRegionsBuilder
	arm.addFunc(0x1001)
	b.arm32 = arm.regions()
	got := decodeNative(t, b)
	if len(got) != 2 || got[0].Op != "" || got[0].Len != 4 || got[1].Op != "BX" {
		t.Errorf("unknown wide instruction split: %+v", got)
	}
}

func TestXtensaUnknownWidth(t *testing.T) {
	b := nativeBinary(t, "xtensa", 0x1000, "0400000df0")
	got := decodeNative(t, b)
	if len(got) != 2 || got[0].Op != "" || got[0].Len != 3 || got[1].Op != "RET.N" {
		t.Errorf("unknown Xtensa instruction split: %+v", got)
	}
}
