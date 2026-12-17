package analysis

import (
	"bytes"
	"debug/elf"
	"encoding/hex"
	"os"
	"testing"

	"github.com/loov/disasm/objfile"
)

func TestStackAccesses(t *testing.T) {
	var none StackAccess
	load := func(regs, slots int) StackAccess { return StackAccess{Regs: regs, Slots: slots} }
	store := func(regs, slots int) StackAccess { return StackAccess{Regs: regs, Slots: slots, Store: true} }
	for arch, tests := range map[string][]struct {
		code string
		want StackAccess
	}{
		"amd64": {
			{"4889442410", store(1, 1)},     // MOVQ AX, 0x10(SP)
			{"488b442410", load(1, 1)},      // MOVQ 0x10(SP), AX
			{"4889c3", none},                // MOVQ AX, BX
			{"488b0424", load(1, 1)},        // MOVQ 0(SP), AX
			{"488904dc", none},              // MOVQ AX, 0(SP)(BX*8)
			{"488d7c2410", none},            // LEAQ 0x10(SP), DI
			{"488907", store(1, 1)},         // MOVQ AX, 0(DI)
			{"4885ff", none},                // TESTQ DI, DI
			{"480fbae701", none},            // BTQ $0x1, DI
			{"488907", store(1, 1)},         // MOVQ AX, 0(DI)
			{"488d7808", none},              // LEAQ 0x8(AX), DI
			{"488907", none},                // MOVQ AX, 0(DI)
			{"488d7c2410", none},            // LEAQ 0x10(SP), DI
			{"48c7c701000000", none},        // MOVQ $0x1, DI
			{"488907", none},                // MOVQ AX, 0(DI)
			{"4889e7", none},                // MOVQ SP, DI
			{"488907", store(1, 1)},         // MOVQ AX, 0(DI)
			{"4829e7", none},                // SUBQ SP, DI
			{"488907", none},                // MOVQ AX, 0(DI)
			{"4839442408", load(1, 1)},      // CMPQ 0x8(SP), AX
			{"483b442408", load(1, 1)},      // CMPQ AX, 0x8(SP)
			{"480fba64240801", load(1, 1)},  // BTQ $0x1, 0x8(SP)
			{"480fba6c240801", store(1, 1)}, // BTSQ $0x1, 0x8(SP)
			{"480fb15c2408", store(1, 1)},   // CMPXCHGQ BX, 0x8(SP)
			{"f0480fb15c2408", store(1, 1)}, // LOCK CMPXCHGQ BX, 0x8(SP)
			{"f0480fc74c2410", store(1, 2)}, // LOCK CMPXCHG16B 0x10(SP)
			{"480fc74c2410", store(1, 2)},   // CMPXCHG16B 0x10(SP)
			{"48f73424", load(1, 1)},        // DIVQ 0(SP)
			{"f73c24", load(1, 1)},          // IDIVL 0(SP)
			{"48f72424", load(1, 1)},        // MULQ 0(SP)
			{"48f72c24", load(1, 1)},        // IMULQ 0(SP)
			{"ff1424", load(1, 1)},          // CALL 0(SP)
			{"ff2424", load(1, 1)},          // JMP 0(SP)
			{"ff3424", load(1, 1)},          // PUSHQ 0(SP)
			{"8f0424", store(1, 1)},         // POPQ 0(SP)
			{"0f1f442408", none},            // NOPL 0x8(SP)
			{"0f180c24", none},              // PREFETCHT0 0(SP)
			{"0f0d0c24", none},              // PREFETCHW 0(SP)
			{"440f117c2428", store(1, 2)},   // MOVUPS X15, 0x28(SP)
			{"f30f6f0424", load(1, 2)},      // MOVDQU 0(SP), X0
			{"660f7f0424", store(1, 2)},     // MOVDQA X0, 0(SP)
			{"0f280c24", load(1, 2)},        // MOVAPS 0(SP), X1
			{"660f110c24", store(1, 2)},     // MOVUPD X1, 0(SP)
			{"660f280c24", load(1, 2)},      // MOVAPD 0(SP), X1
			{"c5f8110c24", store(1, 2)},     // VMOVUPS X1, 0(SP)
			{"c5fc110c24", store(1, 4)},     // VMOVUPS Y1, 0(SP)
			{"62f17c48110c24", store(1, 8)}, // VMOVUPS Z1, 0(SP)
			{"62f17e486f0c24", load(1, 8)},  // VMOVDQU32 0(SP), Z1
			{"62f1fe487f0c24", store(1, 8)}, // VMOVDQU64 Z1, 0(SP)
			{"c5fde70424", store(1, 4)},     // VMOVNTDQ Y0, 0(SP)
			{"660f382a0424", load(1, 2)},    // MOVNTDQA 0(SP), X0
			{"c5fff00c24", load(1, 4)},      // VLDDQU 0(SP), Y1
			{"62f17c49110c24", store(1, 8)}, // VMOVUPS Z1, K1, 0(SP)
			{"c5fa110424", store(1, 1)},     // VMOVSS X0, 0(SP)
			{"488d7c2408", none},            // LEAQ 0x8(SP), DI
			{"0f1f07", none},                // NOPL 0(DI)
			{"0f180f", none},                // PREFETCHT0 0(DI)
			{"488b07", load(1, 1)},          // MOVQ 0(DI), AX
			{"ff17", load(1, 1)},            // CALL 0(DI)
			{"488b07", none},                // MOVQ 0(DI), AX
			{"c3", none},                    // RET
		},
		"arm64": {
			{"e00319f8", store(1, 1)}, // MOVD R0, -112(RSP)
			{"e00301aa", none},        // MOVD R1, R0
			{"fe0f11f8", store(1, 1)}, // MOVD.W R30, -240(RSP)
			{"e08700a9", store(2, 2)}, // STP (R0, R1), 8(RSP)
			{"e08740a9", load(2, 2)},  // LDP 8(RSP), (R0, R1)
			{"e0070129", store(2, 1)}, // STPW (R0, R1), 8(RSP)
			{"e0074169", load(2, 1)},  // LDPSW 8(RSP), R1, R0
			{"e08740ad", load(2, 4)},  // FLDPQ 16(RSP), (F0, F1)
			{"e007012d", store(2, 1)}, // FSTPS (F0, F1), 8(RSP)
			{"e087006d", store(2, 2)}, // FSTPD (F0, F1), 8(RSP)
			{"e00781ad", store(2, 4)}, // FSTPQ.W (F0, F1), 32(RSP)
			{"e00740a8", load(2, 2)},  // LDNP (RSP), R1, R0
			{"e0070028", store(2, 1)}, // STNPW (RSP), R1, R0
			{"e00740ac", load(2, 4)},  // ldnp q0, q1, [sp]
			{"e007002c", store(2, 1)}, // stnp s0, s1, [sp]
			{"e007406c", load(2, 2)},  // ldnp d0, d1, [sp]
			{"e00700a8", store(2, 2)}, // STNP (RSP), R1, R0
			{"e0077fc8", load(2, 2)},  // LDXP (RSP), (R0, R1)
			{"e0877f88", load(2, 1)},  // LDAXPW (RSP), (R0, R1)
			{"e00723c8", store(2, 2)}, // STXP (R0, R1), (RSP), R3
			{"e0872388", store(2, 1)}, // STLXPW (R0, R1), (RSP), R3
			{"e07f03c8", store(1, 1)}, // STXR R0, (RSP), R3
			{"e0ff0388", store(1, 1)}, // STLXRW R0, (RSP), R3
			{"e103803d", store(1, 2)}, // FMOVQ F1, (RSP)
			{"e103c03d", load(1, 2)},  // FMOVQ (RSP), F1
			{"e0839ff8", none},        // PRFUM -8(RSP), PLDL1KEEP
			{"e00380f9", none},        // PRFM (RSP), PLDL1KEEP
			{"fb630991", none},        // ADD $600, RSP, R27
			{"600700a9", store(2, 2)}, // STP (R0, R1), (R27)
			{"04000094", none},        // CALL 4(PC)
			{"600300f9", none},        // MOVD R0, (R27)
			{"f4030091", none},        // MOVD RSP, R20
			{"80821ff8", store(1, 1)}, // MOVD R0, -8(R20)
			{"80003fd6", none},        // CALL (R4)
			{"800200f9", none},        // MOVD R0, (R20)
			{"f44300d1", none},        // SUB $16, RSP, R20
			{"f5030091", none},        // MOVD RSP, R21
			{"f45700a8", store(2, 2)}, // STNP (RSP), R21, R20
			{"800200f9", store(1, 1)}, // MOVD R0, (R20)
			{"a00200f9", store(1, 1)}, // MOVD R0, (R21)
			{"145440a9", none},        // LDP (R0), (R20, R21)
			{"800200f9", none},        // MOVD R0, (R20)
			{"a00200f9", none},        // MOVD R0, (R21)
			{"f4030091", none},        // MOVD RSP, R20
			{"f5030091", none},        // MOVD RSP, R21
			{"f4577fc8", load(2, 2)},  // LDXP (RSP), (R20, R21)
			{"800200f9", none},        // MOVD R0, (R20)
			{"a00200f9", none},        // MOVD R0, (R21)
			{"400400a9", none},        // STP (R0, R1), (R2)
			{"f4030091", none},        // MOVD RSP, R20
			{"80023fd6", none},        // CALL (R20)
			{"800200f9", none},        // MOVD R0, (R20)
		},
		"arm": {
			{"910f8de1", store(1, 1)}, // STREX R1, (R13), R0
			{"910fcde1", store(1, 1)}, // STREXB R1, (R13), R0
			{"9f0f9de1", load(1, 1)},  // LDREX (R13), R0
			{"00f0ddf5", none},        // PLD (R13)
		},
		"riscv64": {
			{"b74f0000", none},        // LUI $4, X31
			{"b38f2f00", none},        // ADD X2, X31, X31
			{"23b81f4a", store(1, 1)}, // MOV X1, 1200(X31)
			{"23381100", store(1, 1)}, // MOV X1, 16(X2)
			{"6f008000", none},        // JMP 0x11018
			{"23b81f4a", store(1, 1)}, // MOV X1, 1200(X31)
			{"ef028000", none},        // JAL X5, 0x11020
			{"23b81f4a", none},        // MOV X1, 1200(X31)
			{"930f0101", none},        // ADDI $16, X2, X31
			{"23b41f00", store(1, 1)}, // MOV X1, 8(X31)
			{"b38f2240", none},        // SUB X2, X5, X31
			{"23b41f00", none},        // MOV X1, 8(X31)
			{"b30f5140", none},        // SUB X5, X2, X31
			{"23b41f00", store(1, 1)}, // MOV X1, 8(X31)
			{"2f225118", store(1, 1)}, // SCW X5, (X2), X4
			{"2f325106", store(1, 1)}, // AMOADDD X5, (X2), X4
			{"2f320110", load(1, 1)},  // LRD (X2), X4
			{"930f0100", none},        // MOV X2, X31
			{"23b41f00", store(1, 1)}, // MOV X1, 8(X31)
			{"67800f00", none},        // JMP (X31)
			{"23b41f00", store(1, 1)}, // MOV X1, 8(X31)
		},
		"loong64": {
			{"7effff15", none},        // LU12IW $-5, R30
			{"de8f1000", none},        // ADDV R3, R30
			{"c1c3d229", store(1, 1)}, // MOVV R1, 1200(R30)
			{"c723ed28", load(1, 1)},  // MOVV -1208(R30), R7
			{"00080054", none},        // CALL 2(PC)
			{"c1c3d229", none},        // MOVV R1, 1200(R30)
			{"7e40c002", none},        // ADDV $16, R3, R30
			{"c1c3d229", store(1, 1)}, // MOVV R1, 1200(R30)
			{"a102004c", none},        // CALL (R21)
			{"c1c3d229", none},        // MOVV R1, 1200(R30)
			{"7e001500", none},        // MOVV R3, R30
			{"c1c3d229", store(1, 1)}, // MOVV R1, 1200(R30)
			{"de8f1100", none},        // SUBV R3, R30
			{"c1c3d229", none},        // MOVV R1, 1200(R30)
			{"7ed41100", none},        // SUBV R21, R3, R30
			{"c1c3d229", store(1, 1)}, // MOVV R1, 1200(R30)
			{"64946138", store(1, 1)}, // AMADDV R5, (R3), R4
			{"64000023", store(1, 1)}, // SCV R4, 0(R3)
		},
		"s390x": {
			{"eb14f0300024", store(4, 4)}, // stmg %r1,%r4,48(%r15)
			{"ebe2f0d80004", load(5, 5)},  // lmg %r14,%r2,216(%r15)
			{"eb1270000024", none},        // stmg %r1,%r2,0(%r7)
			{"4110f008", none},            // la %r1,8(%r15)
			{"e310fff0ff71", none},        // lay %r1,-16(%r15)
			{"e310f0080004", load(1, 1)},  // lg %r1,8(%r15)
			{"e310f0080024", store(1, 1)}, // stg %r1,8(%r15)
		},
		"riscv32": {
			{"03228100", load(1, 1)},  // MOVW 8(X2), X4
			{"23221100", store(1, 1)}, // MOVW X1, 4(X2)
			{"93020102", none},        // ADDI $32, X2, X5
			{"03a28200", load(1, 1)},  // MOVW 8(X5), X4
		},
	} {
		t.Run(arch, func(t *testing.T) {
			var code []byte
			for _, tt := range tests {
				var err error
				code, err = hex.AppendDecode(code, []byte(tt.code))
				if err != nil {
					t.Fatal(err)
				}
			}
			insts := disassemble(t, arch, code)
			got := StackAccesses(arch, insts)
			if len(insts) != len(tests) || len(got) != len(tests) {
				t.Fatalf("got %d instructions, %d accesses, want %d", len(insts), len(got), len(tests))
			}
			for i, tt := range tests {
				in := insts[i]
				if in.Op == "" || in.Len*2 != len(tt.code) {
					t.Fatalf("%d: %s decoded as %+v", i, tt.code, in)
				}
				if got[i] != tt.want {
					t.Errorf("%d: %s (%s) = %+v, want %+v", i, in.Text, in.Op, got[i], tt.want)
				}
			}
		})
	}
}

// Put the sequence in a private copy of an ELF fixture so the tests see
// the same Op, Text, GNU and Call fields as users of Binary.Disassemble.
func disassemble(t *testing.T, arch string, code []byte) []objfile.Inst {
	t.Helper()
	file := "testprog_linux_" + arch
	if arch == "riscv32" {
		file = "esp32c3.elf"
	}
	data, err := os.ReadFile("../objfile/testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	ef, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	sec := ef.Section(".text")
	if sec == nil || sec.Size < uint64(len(code)) {
		t.Fatal("missing or short .text section")
	}
	copy(data[sec.Offset:], code)
	b, err := objfile.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if b.Arch != arch || len(b.Funcs) == 0 {
		t.Fatalf("unexpected fixture %s", file)
	}
	fn := b.Funcs[0]
	fn.Addr, fn.Size = sec.Addr, uint64(len(code))
	insts, err := b.Disassemble(&fn)
	if err != nil {
		t.Fatal(err)
	}
	return insts
}

func TestStackAccessesPseudo(t *testing.T) {
	insts := []objfile.Inst{
		{Text: "BYTE 0x10(SP)"},
		{Op: "ADD", Text: "ADDQ 0x8(SP), 0x10(SP)"},
	}
	got := StackAccesses("amd64", insts)
	if got[0] != (StackAccess{}) || got[1] != (StackAccess{1, 1, true}) {
		t.Errorf("expected padding followed by one store, got %v", got)
	}
	if got := StackAccesses("wasm", []objfile.Inst{{Op: "i32.const", Text: "i32.const 16"}}); got[0] != (StackAccess{}) {
		t.Errorf("unexpected wasm access %v", got)
	}
}
