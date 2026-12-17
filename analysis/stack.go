// Package analysis finds properties of disassembled code that matter
// for performance: stack traffic from spills and reloads, bounds
// checks, heap allocations and write barriers.
package analysis

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/loov/disasm/objfile"
)

// StackAccess is how one instruction touches the stack frame.
type StackAccess struct {
	// Regs is the number of registers moved: 2 for arm64 paired loads
	// and stores, the range length for s390x load/store-multiple, 1
	// otherwise. Zero when the instruction does not touch the stack.
	Regs int
	// Slots is the number of 8-byte stack slots touched: 2 for a
	// 16-byte access (arm64 STP, amd64 MOVUPS), 4 for a 32-byte FSTPQ,
	// 1 for anything 8 bytes or narrower.
	Slots int
	// Store reports a write to the stack, a spill. Otherwise the
	// access reads it, a reload.
	Store bool
}

// StackAccesses reports the stack access of each instruction in
// insts, which are the instructions of one function in order. arch is
// the GOARCH of the binary.
//
// Besides spills and reloads it reports stack-passed call arguments
// and prologue register saves, because they use the same addressing.
// Regs and Slots weigh the same access two ways. Regs follows register
// pressure. Slots follows memory traffic, and stays the same when the
// compiler swaps a pair or vector access for scalar ones.
//
// When a frame is too large for a direct displacement, the compiler
// reaches it through a scratch register, as in
//
//	arm64    ADD $off, RSP, R27
//	amd64    LEAQ off(SP), DI
//	riscv64  LUI $k, X31; ADD X2, X31, X31
//	loong64  LU12IW $k, R30; ADDV R3, R30
//
// These setup instructions count zero because they move no data.
// Memory operands through the scratch register count as stack accesses
// until another instruction overwrites the register or a call clobbers
// it.
//
// Register-indexed stack operands such as 0x10(SP)(BX*8) and
// (RSP)(R2) count zero. They index stack arrays rather than spill
// slots, and counting them would mostly add noise from loops. Bulk
// copies and clears through runtime.duffzero, runtime.duffcopy or
// REP MOVS have no per-site stack operand, so they count zero too.
func StackAccesses(arch string, insts []objfile.Inst) []StackAccess {
	out := make([]StackAccess, len(insts))
	// alias is the set of registers currently holding a stack address.
	// The scan ignores control flow. The compiler sets up the scratch
	// register right before its uses, so joins don't matter.
	alias := map[string]bool{}
	sp := spName[arch]
	for i, in := range insts {
		if in.Op == "" {
			continue
		}
		// The rendered op carries widths and pseudo-ops such as MOVV
		// (an OR with zero). Use the decoder op for instruction identity.
		op, rest, ok := strings.Cut(strings.TrimPrefix(in.Text, "LOCK "), " ")
		op, _, _ = strings.Cut(op, ".")
		if !ok || noAccess(arch, in) {
			if in.Call {
				clear(alias)
			}
			continue
		}
		// ppc64 GoSyntax joins operands with a bare comma and the other
		// architectures with comma-space, so the space is optional.
		var args []string
		for arg := range strings.SplitSeq(rest, ",") {
			args = append(args, strings.TrimPrefix(arg, " "))
		}
		isStack := func(arg string) bool {
			_, ok := StackRef(arch, arg)
			return ok || alias[memBase(arg)]
		}

		dst := args[len(args)-1]
		readonly := readOnly(in.Op, len(args))
		if !leaOps[op] && slices.ContainsFunc(args, isStack) {
			regs, slots := weight(op, args, in.GNU)
			out[i] = StackAccess{
				Regs:  regs,
				Slots: slots,
				Store: writesMemory(in.Op) || isStack(dst) && !readonly,
			}
		}

		if sp == "" {
			continue
		}
		switch {
		case in.Call:
			clear(alias)
		case readonly || in.Op == "STNP":
			// STNP lists its two source registers after memory.
		case arch == "arm64" && pairSlots[op] != 0 && strings.HasPrefix(in.Op, "LD") && len(args) == 3:
			// LDP lists (R0, R1), LDNP lists R1, R0.
			delete(alias, strings.TrimPrefix(args[1], "("))
			delete(alias, strings.TrimSuffix(dst, ")"))
		case dst != sp && stackAddress(op, args, sp),
			leaOps[op] && len(args) == 2 && isStack(args[0]):
			alias[dst] = true
		default:
			delete(alias, dst)
		}
	}
	return out
}

// StackRef reports whether a rendered operand is a stack-pointer
// displacement on arch, such as 0x10(SP) on amd64 or -112(RSP) on
// arm64, and returns its register part: (SP), (RSP). Wasm has no
// stack-pointer register, so every operand reports false.
func StackRef(arch, arg string) (reg string, ok bool) {
	re := spDisp[arch]
	if re == nil {
		return "", false
	}
	m := re.FindStringSubmatch(arg)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// spDisp maps each architecture to the operand pattern of its
// stack-pointer displacements, as rendered by GoSyntax: 0x10(SP) on
// amd64/386, -112(RSP) on arm64, 16(X2) on RISC-V, -128(R1) on ppc64,
// 48(R3) on loong64, -0x50(R13) on arm, and on s390x both the plain
// -104(R15) form and the indexed -104(R0)(R15*1) form. An empty arch
// matches the SP, RSP and X2 forms, for callers that do not know it.
var spDisp = map[string]*regexp.Regexp{
	"":        spPattern(`\(SP\)|\(RSP\)|\(X2\)`),
	"amd64":   spPattern(`\(SP\)`),
	"386":     spPattern(`\(SP\)`),
	"arm64":   spPattern(`\(RSP\)`),
	"riscv32": spPattern(`\(X2\)`),
	"riscv64": spPattern(`\(X2\)`),
	"ppc64":   spPattern(`\(R1\)`),
	"ppc64le": spPattern(`\(R1\)`),
	"loong64": spPattern(`\(R3\)`),
	"arm":     spPattern(`\(R13\)`),
	"s390x":   spPattern(`\(R15\)|\(R0\)\(R15\*1\)`),
}

// spPattern builds a stack-displacement matcher from alternatives for
// the register part. The offset before it is optional, hex on
// amd64, 386 and arm, decimal elsewhere.
func spPattern(tail string) *regexp.Regexp {
	return regexp.MustCompile(`^(?:-?(?:0x[0-9a-f]+|\d+))?(` + tail + `)$`)
}

// pairSlots maps the arm64 mnemonics that move two registers per
// memory access to the number of 8-byte stack slots they touch: 1 for
// the 32-bit pairs, 2 for the 64-bit ones, 4 for the 128-bit ones.
var pairSlots = map[string]int{
	"LDPW": 1, "STPW": 1, "LDPSW": 1, "FLDPS": 1, "FSTPS": 1,
	"LDP": 2, "STP": 2,
	"FLDPD": 2, "FSTPD": 2,
	"FLDPQ": 4, "FSTPQ": 4,
	"LDNP": 2, "STNP": 2, "LDNPW": 1, "STNPW": 1,
	"VLDNP": 2, "VSTNP": 2,
	"LDXP": 2, "LDAXP": 2, "STXP": 2, "STLXP": 2,
	"LDXPW": 1, "LDAXPW": 1, "STXPW": 1, "STLXPW": 1,
}

var leaOps = map[string]bool{"LEAQ": true, "LEAL": true, "LEAW": true}

// stackAddress reports whether the Go operands compute an SP-relative
// address. In SUB a, b, d the result is b-a. SUB a, d computes d-a.
func stackAddress(op string, args []string, sp string) bool {
	switch op {
	case "ADD", "ADDI", "ADDV", "ADDVU", "ADDQ", "ADDL":
		return slices.Contains(args[:len(args)-1], sp)
	case "SUB", "SUBV", "SUBVU":
		return len(args) == 3 && args[1] == sp && args[0] != sp
	case "MOV", "MOVD", "MOVV", "MOVQ", "MOVL":
		return len(args) == 2 && args[0] == sp
	}
	return false
}

// spName is the stack-pointer register as it is rendered in register
// (non-memory) operands, for the architectures whose compilers
// materialize stack addresses into scratch registers. The other
// architectures only use direct displacements and have no entry.
var spName = map[string]string{
	"amd64":   "SP",
	"386":     "SP",
	"arm64":   "RSP",
	"riscv32": "X2",
	"riscv64": "X2",
	"loong64": "R3",
}

// noAccess excludes hints and register branches whose operands look
// like memory. Only x86 indirect branches can read a target from memory.
func noAccess(arch string, in objfile.Inst) bool {
	switch in.Op {
	case "NOP", "PRFM", "PRFUM", "PLD", "PLDW", "PLI", "PRELD", "PRELDX":
		return true
	case "BLR", "BR", "JALR", "JIRL", "BLX":
		return true
	}
	if arch == "s390x" {
		// LA and LAY have the same Go spelling as an actual load.
		gnu, _, _ := strings.Cut(in.GNU, " ")
		return gnu == "la" || gnu == "lay" || gnu == "pfd"
	}
	return strings.HasPrefix(in.Op, "PREFETCH")
}

// readOnly reports whether the last operand is only read.
func readOnly(op string, nargs int) bool {
	switch op {
	case "BT", "BTQ", "BTL", "BTW", "CALL", "JMP", "LCALL", "LJMP", "PUSH":
		return true
	case "MUL", "IMUL", "DIV", "IDIV":
		return nargs == 1
	}
	// CMPXCHG may write the operand even though its prefix is CMP.
	return strings.HasPrefix(op, "TEST") || (strings.HasPrefix(op, "CMP") && !strings.HasPrefix(op, "CMPXCHG"))
}

// These stores and atomic updates place a source, status or result
// register after their memory operand.
func writesMemory(op string) bool {
	return op == "STNP" || strings.HasPrefix(op, "STREX") ||
		strings.HasPrefix(op, "STX") || strings.HasPrefix(op, "STLX") ||
		strings.HasPrefix(op, "SC.") || strings.HasPrefix(op, "AM")
}

// weight is the number of registers a stack access by op moves and
// the number of 8-byte stack slots it touches.
func weight(op string, args []string, gnu string) (regs, slots int) {
	if s, ok := pairSlots[op]; ok {
		// VLDNP and VSTNP lose the register width in Go syntax.
		if op == "VLDNP" || op == "VSTNP" {
			_, operands, _ := strings.Cut(gnu, " ")
			switch {
			case strings.HasPrefix(operands, "q"):
				return 2, 4
			case strings.HasPrefix(operands, "s"):
				return 2, 1
			}
		}
		return 2, s
	}
	switch strings.TrimPrefix(op, "V") {
	case "FMOVQ", "CMPXCHG16B":
		return 1, 2
	case "MOVUPS", "MOVAPS", "MOVUPD", "MOVAPD", "MOVOU", "MOVO", "MOVDQU", "MOVDQA",
		"MOVDQU8", "MOVDQU16", "MOVDQU32", "MOVDQU64", "MOVDQA32", "MOVDQA64",
		"LDDQU", "MOVNTDQ", "MOVNTDQA", "MOVNTPS", "MOVNTPD":
		for _, arg := range args {
			if strings.HasPrefix(arg, "Y") {
				return 1, 4
			}
			if strings.HasPrefix(arg, "Z") {
				return 1, 8
			}
		}
		return 1, 2
	}
	if (op == "LMG" || op == "STMG") && len(args) == 3 {
		// LMG puts memory first, STMG puts it last.
		if op == "LMG" {
			args = args[1:]
		}
		a, aok := regNum(args[0])
		b, bok := regNum(args[1])
		if aok && bok {
			// The register range wraps modulo 16.
			r := (b-a+16)%16 + 1
			return r, r
		}
	}
	return 1, 1
}

// regNum returns the number of a rendered s390x general register.
func regNum(s string) (int, bool) {
	num, ok := strings.CutPrefix(s, "R")
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(num)
	return n, err == nil && n < 16
}

// memBase returns the base register of a rendered memory operand such
// as (R27) or -8(R27), or "" when arg is not that shape.
func memBase(arg string) string {
	if !strings.HasSuffix(arg, ")") {
		return ""
	}
	i := strings.LastIndex(arg, "(")
	if i < 0 {
		return ""
	}
	if off := arg[:i]; off != "" {
		if _, err := strconv.ParseInt(off, 0, 64); err != nil {
			return ""
		}
	}
	return arg[i+1 : len(arg)-1]
}
