package objfile

import (
	"errors"
	"sync"
	"testing"
)

func TestCloseRetry(t *testing.T) {
	failed := errors.New("unmap")
	calls := 0
	b := &Binary{closeMapping: func() error {
		calls++
		if calls == 1 {
			return failed
		}
		return nil
	}}
	if !errors.Is(b.Close(), failed) {
		t.Fatal("lost unmap error")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := b.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if calls != 2 {
		t.Fatalf("unmap called %d times, want one retry", calls)
	}
}

func TestCodeCapacity(t *testing.T) {
	data := make([]byte, 16)
	b := new(Binary)
	b.addText(0, data)
	for _, f := range []Func{{bin: b, Addr: 1, Size: 2}, {code: data[1:3]}} {
		if code := f.Code(); len(code) != 2 || cap(code) != 2 {
			t.Errorf("len %d cap %d", len(code), cap(code))
		}
	}
}
