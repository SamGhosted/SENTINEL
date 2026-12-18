// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package pkgvuln

import "testing"

func TestDpkg(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0-1", "1.0-2", -1},
		{"1:1.0", "2.0", 1},    // epoch wins
		{"1.0~rc1", "1.0", -1}, // tilde sorts before everything
		{"1.0~rc1-1", "1.0~rc2-1", -1},
		{"1.0", "1.0-0", 0}, // missing revision equals 0
		{"3.0.11-1~deb12u2", "3.0.11-1~deb12u3", -1},
		{"3.0.11-1~deb12u2", "3.0.11-1", -1}, // security update below unstable
		{"2.36-9+deb12u4", "2.36-9+deb12u10", -1},
		{"1.2.3a", "1.2.3", 1},
		{"1.2.3+b1", "1.2.3", 1},
		{"0.9.8", "0.10", -1},
		{"1.0.0", "1.00", 1},
		{"7.88.1-10+deb12u5", "7.88.1-10+deb12u8", -1},
		{"1.1.1n-0+deb11u4", "1.1.1n-0+deb11u5", -1},
	}
	for _, c := range cases {
		if got := Compare(KindDpkg, c.a, c.b); got != c.want {
			t.Errorf("dpkg %q vs %q = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := Compare(KindDpkg, c.b, c.a); got != -c.want {
			t.Errorf("dpkg %q vs %q not antisymmetric", c.b, c.a)
		}
	}
}

func TestRPM(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0-1", "1.0-1", 0},
		{"1.0-1.el9", "1.0-2.el9", -1},
		{"1:1.0-1", "2.0-1", 1},
		{"1.0~rc1-1", "1.0-1", -1},
		{"1.0^git1-1", "1.0-1", 1},
		{"1.0^git1-1", "1.1-1", -1},
		{"2.0.1a", "2.0.1", 1},
		{"5.4.17-2136.320.7.el9", "5.4.17-2136.330.7.el9", -1},
		{"1.010", "1.9", 1},
		{"1.0", "1.0-5", 0}, // no release: any release
		{"3.0.7-24.el9", "3.0.7-27.el9_4", -1},
	}
	for _, c := range cases {
		if got := Compare(KindRPM, c.a, c.b); got != c.want {
			t.Errorf("rpm %q vs %q = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestAPK(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.3-r0", "1.2.3-r1", -1},
		{"1.2.3_rc1-r0", "1.2.3-r0", -1},
		{"1.2.3_p1-r0", "1.2.3-r0", 1},
		{"1.2.3a-r0", "1.2.3-r0", 1},
		{"3.1.4-r5", "3.1.10-r0", -1},
		{"1.36.1-r5", "1.36.1-r15", -1},
	}
	for _, c := range cases {
		if got := Compare(KindAPK, c.a, c.b); got != c.want {
			t.Errorf("apk %q vs %q = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestKindOf(t *testing.T) {
	if KindOf("Debian:12") != KindDpkg || KindOf("Ubuntu:24.04:LTS") != KindDpkg || KindOf("AlmaLinux:9") != KindRPM || KindOf("Alpine:v3.20") != KindAPK || KindOf("npm") != 0 {
		t.Fatal("ecosystems")
	}
}
