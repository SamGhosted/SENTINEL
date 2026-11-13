package version

import "testing"

func TestVersionSet(t *testing.T) {
	if Version == "" {
		t.Fatal("version must not be empty")
	}
}
