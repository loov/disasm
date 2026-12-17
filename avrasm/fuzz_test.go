package avrasm

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// TestExhaustiveObjdump decodes every 16-bit word (each followed by a
// zero word, the address of the 32-bit forms) and compares with GNU
// avr-objdump. Skipped unless AVRASM_FUZZ is set.
func TestExhaustiveObjdump(t *testing.T) {
	if os.Getenv("AVRASM_FUZZ") == "" {
		t.Skip("AVRASM_FUZZ not set")
	}
	var text []byte
	for w := range 0x10000 {
		text = binary.LittleEndian.AppendUint32(text, uint32(w))
	}
	path := filepath.Join(t.TempDir(), "fuzz.elf")
	if err := os.WriteFile(path, minimalAVRELF(t, text), 0o644); err != nil {
		t.Fatal(err)
	}
	compareObjdump(t, path, 0, text)
}

// minimalAVRELF wraps code in an ELF32 AVR executable with a .text section.
func minimalAVRELF(t *testing.T, code []byte) []byte {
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
	write(uint16(2))  // ET_EXEC
	write(uint16(83)) // EM_AVR
	write(uint32(1))
	write(uint32(0)) // entry
	write(uint32(0)) // phoff
	write(uint32(shOff))
	write(uint32(0x85)) // e_flags: avr5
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
	shdr(1, 1, 6, 0, ehsz, uint32(len(code)), 0, 0, 2, 0)
	shdr(7, 3, 0, 0, uint32(shstrOff), uint32(len(shstr)), 0, 0, 1, 0)
	return b.Bytes()
}
