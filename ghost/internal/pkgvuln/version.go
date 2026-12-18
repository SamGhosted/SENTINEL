// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package pkgvuln

import (
	"strconv"
	"strings"
)

// Kind of version scheme, by ecosystem.
type Kind int

const (
	KindDpkg Kind = iota + 1 // Debian, Ubuntu
	KindRPM                  // AlmaLinux, Rocky Linux, Red Hat, openSUSE, SUSE
	KindAPK                  // Alpine
)

// KindOf returns the version scheme of an OSV ecosystem ("Debian:12",
// "Ubuntu:24.04:LTS", "AlmaLinux:9", "Alpine:v3.20"…), or 0.
func KindOf(ecosystem string) Kind {
	base, _, _ := strings.Cut(ecosystem, ":")
	switch base {
	case "Debian", "Ubuntu":
		return KindDpkg
	case "AlmaLinux", "Rocky Linux", "Red Hat", "openSUSE", "SUSE", "Mageia", "openEuler":
		return KindRPM
	case "Alpine":
		return KindAPK
	}
	return 0
}

// Compare compares two versions of the given scheme: -1, 0 or 1.
func Compare(k Kind, a, b string) int {
	switch k {
	case KindDpkg:
		return dpkgCompare(a, b)
	case KindRPM:
		return rpmCompare(a, b)
	case KindAPK:
		return apkCompare(a, b)
	}
	return strings.Compare(a, b)
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// ---- dpkg (Debian Policy §5.6.12; same algorithm as dpkg's verrevcmp) ----

func splitEpoch(v string) (int, string) {
	if i := strings.IndexByte(v, ':'); i > 0 {
		if e, err := strconv.Atoi(v[:i]); err == nil {
			return e, v[i+1:]
		}
	}
	return 0, v
}

func dpkgParse(v string) (epoch int, upstream, revision string) {
	epoch, rest := splitEpoch(strings.TrimSpace(v))
	if i := strings.LastIndexByte(rest, '-'); i >= 0 {
		return epoch, rest[:i], rest[i+1:]
	}
	return epoch, rest, ""
}

func dpkgOrder(s string, i int) int {
	if i >= len(s) {
		return 0
	}
	c := s[i]
	switch {
	case isDigit(c):
		return 0
	case isAlpha(c):
		return int(c)
	case c == '~':
		return -1
	}
	return int(c) + 256
}

func verrevcmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		first := 0
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			ac, bc := dpkgOrder(a, i), dpkgOrder(b, j)
			if ac != bc {
				return sign(ac - bc)
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		for i < len(a) && j < len(b) && isDigit(a[i]) && isDigit(b[j]) {
			if first == 0 {
				first = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if i < len(a) && isDigit(a[i]) {
			return 1
		}
		if j < len(b) && isDigit(b[j]) {
			return -1
		}
		if first != 0 {
			return sign(first)
		}
	}
	return 0
}

func dpkgCompare(a, b string) int {
	ea, ua, ra := dpkgParse(a)
	eb, ub, rb := dpkgParse(b)
	if ea != eb {
		return sign(ea - eb)
	}
	if c := verrevcmp(ua, ub); c != 0 {
		return c
	}
	return verrevcmp(ra, rb)
}

// ---- RPM (rpmvercmp, epoch:version-release) ----

func rpmvercmp(a, b string) int {
	if a == b {
		return 0
	}
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for i < len(a) && !isDigit(a[i]) && !isAlpha(a[i]) && a[i] != '~' && a[i] != '^' {
			i++
		}
		for j < len(b) && !isDigit(b[j]) && !isAlpha(b[j]) && b[j] != '~' && b[j] != '^' {
			j++
		}
		ta, tb := i < len(a) && a[i] == '~', j < len(b) && b[j] == '~'
		if ta || tb {
			if !ta {
				return 1
			}
			if !tb {
				return -1
			}
			i++
			j++
			continue
		}
		ca, cb := i < len(a) && a[i] == '^', j < len(b) && b[j] == '^'
		if ca || cb {
			if i >= len(a) {
				return -1
			}
			if j >= len(b) {
				return 1
			}
			if !ca {
				return 1
			}
			if !cb {
				return -1
			}
			i++
			j++
			continue
		}
		if i >= len(a) || j >= len(b) {
			break
		}
		si, sj := i, j
		num := isDigit(a[i])
		if num {
			for i < len(a) && isDigit(a[i]) {
				i++
			}
			for j < len(b) && isDigit(b[j]) {
				j++
			}
		} else {
			for i < len(a) && isAlpha(a[i]) {
				i++
			}
			for j < len(b) && isAlpha(b[j]) {
				j++
			}
		}
		if sj == j { // segments of different types: numeric is newer
			if num {
				return 1
			}
			return -1
		}
		x, y := a[si:i], b[sj:j]
		if num {
			x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
			if len(x) != len(y) {
				return sign(len(x) - len(y))
			}
		}
		if c := strings.Compare(x, y); c != 0 {
			return c
		}
	}
	switch {
	case i >= len(a) && j >= len(b):
		return 0
	case i < len(a):
		return 1
	}
	return -1
}

func rpmParse(v string) (epoch int, version, release string) {
	epoch, rest := splitEpoch(strings.TrimSpace(v))
	if i := strings.LastIndexByte(rest, '-'); i >= 0 {
		return epoch, rest[:i], rest[i+1:]
	}
	return epoch, rest, ""
}

func rpmCompare(a, b string) int {
	ea, va, ra := rpmParse(a)
	eb, vb, rb := rpmParse(b)
	if ea != eb {
		return sign(ea - eb)
	}
	if c := rpmvercmp(va, vb); c != 0 {
		return c
	}
	if ra == "" || rb == "" { // a version without release matches any release
		return 0
	}
	return rpmvercmp(ra, rb)
}

// ---- Alpine (apk: digits.letter_suffix-rN) ----

var apkSuffix = map[string]int{"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "": 0, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}

type apkVer struct {
	nums     []int
	letter   byte
	suffixes [][2]int // kind, number
	rev      int
}

func apkParse(v string) apkVer {
	var r apkVer
	v = strings.TrimSpace(v)
	if i := strings.LastIndex(v, "-r"); i >= 0 {
		if n, err := strconv.Atoi(v[i+2:]); err == nil {
			r.rev, v = n, v[:i]
		}
	}
	main, suf, _ := strings.Cut(v, "_")
	if n := len(main); n > 0 && isAlpha(main[n-1]) {
		r.letter, main = main[n-1], main[:n-1]
	}
	for _, p := range strings.Split(main, ".") {
		n, _ := strconv.Atoi(p)
		r.nums = append(r.nums, n)
	}
	if suf != "" {
		for _, s := range strings.Split(suf, "_") {
			k := 0
			for k < len(s) && isAlpha(s[k]) {
				k++
			}
			n, _ := strconv.Atoi(s[k:])
			r.suffixes = append(r.suffixes, [2]int{apkSuffix[s[:k]], n})
		}
	}
	return r
}

func apkCompare(a, b string) int {
	x, y := apkParse(a), apkParse(b)
	for i := 0; i < len(x.nums) || i < len(y.nums); i++ {
		var p, q int
		if i < len(x.nums) {
			p = x.nums[i]
		}
		if i < len(y.nums) {
			q = y.nums[i]
		}
		if p != q {
			return sign(p - q)
		}
	}
	if x.letter != y.letter {
		return sign(int(x.letter) - int(y.letter))
	}
	for i := 0; i < len(x.suffixes) || i < len(y.suffixes); i++ {
		var p, q [2]int
		if i < len(x.suffixes) {
			p = x.suffixes[i]
		}
		if i < len(y.suffixes) {
			q = y.suffixes[i]
		}
		if p[0] != q[0] {
			return sign(p[0] - q[0])
		}
		if p[1] != q[1] {
			return sign(p[1] - q[1])
		}
	}
	return sign(x.rev - y.rev)
}
