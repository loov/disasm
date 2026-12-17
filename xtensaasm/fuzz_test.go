package xtensaasm

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
)

// TestFuzzObjdump packs narrow and wide words at their actual widths.
// Each sample must start on an instruction boundary in GNU objdump.
func TestFuzzObjdump(t *testing.T) {
	if os.Getenv("XTENSAASM_FUZZ") == "" {
		t.Skip("XTENSAASM_FUZZ not set")
	}
	var text []byte
	samples := 0
	for w := range 0x10000 {
		if op0 := w & 0xf; op0 >= 8 && op0 <= 13 {
			text = binary.LittleEndian.AppendUint16(text, uint16(w))
			samples++
		}
	}
	rng := rand.New(rand.NewPCG(3, 4))
	for range 200000 {
		w := rng.Uint32()
		if w&0xf < 8 {
			text = append(text, byte(w), byte(w>>8), byte(w>>16))
			samples++
		}
	}
	path := filepath.Join(t.TempDir(), "fuzz.elf")
	if err := os.WriteFile(path, minimalXtensaELF(t, text), 0o644); err != nil {
		t.Fatal(err)
	}
	compared := compareObjdump(t, path, 0, text, false)
	// GNU recognizes about 72% of this seeded corpus as supported instructions.
	if compared < 2*samples/3 {
		t.Fatalf("only %d of %d instructions compared", compared, samples)
	}
}

func minimalXtensaELF(t *testing.T, code []byte) []byte {
	var b bytes.Buffer
	write := func(v any) {
		if err := binary.Write(&b, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	const ehsz = 52
	shstr := []byte("\x00.text\x00.shstrtab\x00")
	shstrOff := ehsz + len(code)
	shOff := (shstrOff + len(shstr) + 3) &^ 3
	b.Write([]byte{0x7f, 'E', 'L', 'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	write(uint16(2))
	write(uint16(94)) // EM_XTENSA
	write(uint32(1))
	write(uint32(0))
	write(uint32(0))
	write(uint32(shOff))
	write(uint32(0x300)) // e_flags: XT_INSN|XT_LIT as TinyGo sets
	write(uint16(ehsz))
	write(uint16(32))
	write(uint16(0))
	write(uint16(40))
	write(uint16(3))
	write(uint16(2))
	b.Write(code)
	b.Write(shstr)
	for b.Len() < shOff {
		b.WriteByte(0)
	}
	shdr := func(v ...uint32) {
		for _, x := range v {
			write(x)
		}
	}
	shdr(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	shdr(1, 1, 6, 0, ehsz, uint32(len(code)), 0, 0, 4, 0)
	shdr(7, 3, 0, 0, uint32(shstrOff), uint32(len(shstr)), 0, 0, 1, 0)
	return b.Bytes()
}
