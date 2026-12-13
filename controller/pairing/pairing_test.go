package pairing

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSingleUseAndExpiry(t *testing.T) {
	now := time.Now()
	m := NewManager(func() time.Time { return now })
	code, err := m.Create(&Pending{Hostname: "a"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Lookup(code); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Take(code); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Take(code); err != ErrNotFound {
		t.Fatal("code reusable")
	}
	code2, _ := m.Create(&Pending{})
	now = now.Add(TTL)
	if _, err := m.Lookup(code2); err != ErrNotFound {
		t.Fatal("expired code accepted")
	}
}

func TestNormalize(t *testing.T) {
	m := NewManager(nil)
	code, _ := m.Create(&Pending{})
	if _, err := m.Lookup(" ray " + code[4:8] + code[9:]); err != nil {
		t.Fatalf("lenient input rejected: %v", err)
	}
}

func TestConcurrentTakeOnlyOnce(t *testing.T) {
	m := NewManager(nil)
	code, _ := m.Create(&Pending{})
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := m.Take(code); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("code taken %d times", wins.Load())
	}
}

func TestPendingCap(t *testing.T) {
	m := NewManager(nil)
	for i := 0; i < MaxPending; i++ {
		if _, err := m.Create(&Pending{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Create(&Pending{}); err != ErrTooMany {
		t.Fatal("pending cap not enforced")
	}
}
