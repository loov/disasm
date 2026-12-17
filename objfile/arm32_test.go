package objfile

import (
	"slices"
	"testing"
)

func TestArmPool(t *testing.T) {
	code := []byte{
		0x00, 0x00, 0x9f, 0xe5, // LDR R0, [PC] -> pool at +8
		0x1e, 0xff, 0x2f, 0xe1, // BX LR
		0x40, 0x12, 0x0b, 0x00, // pool word 0xb1240
	}
	pool := armPool(code)
	if len(pool) != 1 || !pool[8] {
		t.Fatalf("pool = %v, want {8}", pool)
	}
}

func TestRegions(t *testing.T) {
	arm := []byte{
		0x00, 0x00, 0x9f, 0xe5, // LDR R0, [PC] -> pool at +8
		0x1e, 0xff, 0x2f, 0xe1, // BX LR
		0x40, 0x12, 0x0b, 0x00, // pool word
	}
	thumb := []byte{0x70, 0x47} // BX LR
	data := []byte{0x01, 0x02, 0x03, 0x04}

	check := func(t *testing.T, b *Binary, fn *Func, want []Region) {
		t.Helper()
		if got := b.Regions(fn); !slices.Equal(got, want) {
			t.Errorf("Regions = %v, want %v", got, want)
		}
		// Disassemble must split the code the same way.
		insts, err := b.Disassemble(fn)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range want {
			if r.Kind != RegionData {
				continue
			}
			for _, inst := range insts {
				off := int(inst.Addr - fn.Addr)
				if off >= r.Off && off < r.Off+r.Len && inst.Op != "" {
					t.Errorf("data at +%d decoded as %s", off, inst.Text)
				}
			}
		}
	}
	newBinary := func(code []byte, build func(*armRegionsBuilder)) (*Binary, *Func) {
		b := &Binary{Arch: "arm"}
		b.addText(0x1000, code)
		var rb armRegionsBuilder
		build(&rb)
		b.arm32 = rb.regions()
		return b, &Func{Addr: 0x1000, Size: uint64(len(code)), bin: b}
	}

	t.Run("mapping", func(t *testing.T) {
		code := slices.Concat(arm, thumb, data)
		b, fn := newBinary(code, func(rb *armRegionsBuilder) {
			rb.addMapping("$a", 0x1000)
			rb.addMapping("$t.1", 0x100c)
			rb.addMapping("$d", 0x100e)
		})
		// With mapping symbols the pool is not inferred.
		check(t, b, fn, []Region{{0, 12, RegionARM}, {12, 2, RegionThumb}, {14, 4, RegionData}})
	})
	t.Run("thumb", func(t *testing.T) {
		b, fn := newBinary(thumb, func(rb *armRegionsBuilder) { rb.addFunc(0x1001) })
		check(t, b, fn, []Region{{0, 2, RegionThumb}})
	})
	t.Run("pool", func(t *testing.T) {
		b, fn := newBinary(arm, func(*armRegionsBuilder) {})
		check(t, b, fn, []Region{{0, 8, RegionARM}, {8, 4, RegionData}})
	})
	t.Run("other arch", func(t *testing.T) {
		b := &Binary{Arch: "arm64"}
		if r := b.Regions(&Func{bin: b}); r != nil {
			t.Errorf("Regions = %v, want nil", r)
		}
	})
}
