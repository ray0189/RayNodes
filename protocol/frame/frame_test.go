package frame

import (
	"bytes"
	"testing"
)

func TestRoundTripAndLimits(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, map[string]int{"a": 1}); err != nil {
		t.Fatal(err)
	}
	var out struct{ A int }
	if err := ReadJSON(bytes.NewReader(buf.Bytes()), &out, 1024); err != nil || out.A != 1 {
		t.Fatalf("roundtrip: %v %v", err, out)
	}
	if err := ReadJSON(bytes.NewReader(buf.Bytes()), &out, 3); err != ErrTooLarge {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}
	buf.Reset()
	WriteJSON(&buf, map[string]int{"unknown": 1})
	if err := ReadJSON(&buf, &out, 1024); err == nil {
		t.Fatal("unknown fields must be rejected")
	}
}

func FuzzReadJSON(f *testing.F) {
	f.Add([]byte{0, 0, 0, 2, '{', '}'})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		var v struct {
			Type string
			N    int
		}
		_ = ReadJSON(bytes.NewReader(data), &v, 4096)
	})
}
