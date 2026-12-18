// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package app

import (
	"errors"
	"strings"
	"testing"
)

// checkKeyPath never panics, and anything shaped like a PEM block is refused
// with the error that does not quote the path.
func FuzzCheckKeyPath(f *testing.F) {
	for _, s := range []string{"", "dev.key", ".ghost-dev/dev-signing.key", "-----BEGIN PRIVATE KEY-----",
		"MC4CAQAwBQYDK2VwBCIEIIYISbKiGhm550MypFQa/RsYnJ8fa9UwpM88ptu9fhQY", "a\x00b", "../../etc/passwd"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, path string) {
		err := checkKeyPath(path)
		if strings.Contains(path, "-----") && !errors.Is(err, errKeyPathLooksLikeKey) {
			t.Fatalf("PEM-shaped path not refused: %v", err)
		}
		if errors.Is(err, errKeyPathLooksLikeKey) && strings.Contains(err.Error(), path) && path != "" {
			t.Fatal("error quotes the path")
		}
	})
}
