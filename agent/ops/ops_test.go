package ops

import "testing"

func TestTargetAllowed(t *testing.T) {
	allow := []string{"127.0.0.1:*", "10.0.0.5:22"}
	cases := map[string]bool{
		"127.0.0.1:22": true, "127.0.0.1:8080": true, "10.0.0.5:22": true,
		"10.0.0.5:23": false, "10.0.0.6:22": false, "localhost:22": false,
		"127.0.0.1:0": false, "127.0.0.1:99999": false, "127.0.0.1": false, "127.0.0.1:*": false,
	}
	for target, want := range cases {
		if got := TargetAllowed(allow, target); got != want {
			t.Errorf("%s: got %v want %v", target, got, want)
		}
	}
}
