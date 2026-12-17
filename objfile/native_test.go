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
