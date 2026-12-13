package ops

import (
	"os"
	"path/filepath"
	"testing"
)

// Runs only where Docker is available: RAYNODES_DOCKER_TESTS=1.
func TestComposeValidateRealDocker(t *testing.T) {
	if os.Getenv("RAYNODES_DOCKER_TESTS") == "" {
		t.Skip("set RAYNODES_DOCKER_TESTS=1")
	}
	dir := t.TempDir()
	good, bad := filepath.Join(dir, "good.yml"), filepath.Join(dir, "bad.yml")
	os.WriteFile(good, []byte("services:\n  web:\n    image: nginx\n    ports: [\"8080:80\"]\n"), 0o644)
	os.WriteFile(bad, []byte("services:\n  web:\n    image: nginx\n    ports: 12\n    bogus_key: 1\n"), 0o644)
	if err := composeValidate(t.Context(), "t", dir, good); err != nil {
		t.Fatal(err)
	}
	if err := composeValidate(t.Context(), "t", dir, bad); err == nil {
		t.Fatal("invalid file accepted")
	} else {
		t.Log(err)
	}
}
