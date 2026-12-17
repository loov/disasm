# disasm

Go packages for reading executables and disassembling their machine code.

- `objfile` opens ELF, Mach-O, PE, WebAssembly (modules and
  components) and Go compile archives; lists functions with their code,
  resolves symbols, maps addresses to source positions from the Go
  pclntab or DWARF, and disassembles into Go and native syntax for
  amd64, 386, arm64, arm (ARM and Thumb), riscv64/32, ppc64/le, s390x,
  loong64, avr, xtensa and wasm.
- `analysis` finds stack spills and reloads, bounds checks, heap
  allocations and write barriers in disassembled code.
- `thumbasm` is a Thumb/Thumb-2 decoder generated from ARM's ISA XML.
- `avrasm`, `xtensaasm` are hand-written decoders for AVR and Xtensa.

`objfile.Open` maps files on Darwin and Linux and reads them into memory
elsewhere. Opening indexes symbols and can scan data sections or reconstruct
WebAssembly memory to locate Go line tables. DWARF line tables load on
demand. The first Xtensa disassembly scans functions for literal pools.

Keep the file intact until `Close` and finish all reads before closing.
Use `objfile.Parse` on a private copy if the file may change in place.
For WebAssembly components with multiple core modules, addresses carry
the module index in the high 32 bits.

```go
func printMain(path string) error {
	bin, err := objfile.Open(path)
	if err != nil {
		return err
	}
	defer bin.Close()
	fn := bin.Func("main.main")
	if fn == nil {
		return fmt.Errorf("main.main not found")
	}
	insts, err := bin.Disassemble(fn)
	if err != nil {
		return err
	}
	for _, in := range insts {
		file, line := bin.PCToLine(in.Addr)
		fmt.Printf("%#x %s %s:%d\n", in.Addr, in.Text, file, line)
	}
	return nil
}
```

## Users

[lensm](https://github.com/loov/lensm) and
[ixdiff](https://github.com/loov/ixdiff) are built on these packages.

## Testing

`go test ./objfile` compares the checked-in ELF, Mach-O, PE and WebAssembly
fixtures against `objfile/testdata/golden`. Each golden includes a hash of
the full dump and selected functions for review. The PowerPC fixture is
little-endian. Big-endian PowerPC uses instruction tests, and the archive
test builds a Go package on demand. After an intended change in
output, regenerate with `go test ./objfile -update` and review the diff.
Set `OBJFILE_DUMP=dir` to write the full dumps for comparing two
versions.
