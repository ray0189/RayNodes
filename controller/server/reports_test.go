package server

import "testing"

func TestCSVSafe(t *testing.T) {
	for in, want := range map[string]string{"=1+1": "'=1+1", "+x": "'+x", "-2": "'-2", "@SUM": "'@SUM", "\tx": "'\tx", "web-1": "web-1", "": ""} {
		if got := csvSafe(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
