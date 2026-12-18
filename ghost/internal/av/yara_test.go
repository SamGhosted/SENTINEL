// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package av

import (
	"strings"
	"testing"
)

const eicar = `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`

func TestYARA(t *testing.T) {
	rules, err := Compile(`
/* test rules */
rule GHOST_Test : test demo {
  meta:
    author = "ghost"
    description = "test rule"
  strings:
    $a = "ghost-test-marker" nocase
    $b = { 4D 5A ?? 00 [2-4] 50 45 }
    $c = /evil[0-9]{3}\.exe/i
    $w = "secret" wide ascii
  condition:
    uint16(0) == 0x5A4D and ($a or $c) and #w >= 1 and filesize < 1MB
}
rule Two_Of { strings: $x = "aa" $y = "bb" $z = "cc" condition: 2 of ($x, $y, $z) }
rule At_Zero { strings: $m = "MZ" condition: $m at 0 and not $m in (5..10) }
rule Alt { strings: $h = { 01 ( 02 | 03 04 ) 05 } condition: any of them }
`)
	if err != nil {
		t.Fatal(err)
	}
	pe := []byte("MZ\x90\x00\x01\x02PE GHOST-TEST-MARKER s\x00e\x00c\x00r\x00e\x00t\x00 EVIL123.EXE aa cc \x01\x03\x04\x05")
	got := strings.Join(Match(rules, pe), ",")
	if got != "GHOST_Test,Two_Of,At_Zero,Alt" {
		t.Fatalf("got %s", got)
	}
	if m := Match(rules, []byte("nothing here")); len(m) != 0 {
		t.Fatalf("%v", m)
	}
	if rules[0].Meta["author"] != "ghost" || len(rules[0].Tags) != 2 {
		t.Fatalf("%+v", rules[0])
	}
	for _, bad := range []string{`import "pe" rule x { condition: true }`, `rule x { strings: $a = "x" condition: $b }`, `rule x { condition: }`,
		`rule x { strings: $a = { 4G } condition: $a }`, `rule a { condition: true } rule a { condition: true }`} {
		if _, err := Compile(bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}

func TestEICARBuiltin(t *testing.T) {
	s, err := NewScanner(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ds := s.ScanBytes("eicar.com", []byte(eicar+"\r\n"))
	if len(ds) == 0 {
		t.Fatal("EICAR not detected")
	}
}

func FuzzYARA(f *testing.F) {
	f.Add(`rule r { strings: $a = "x" condition: $a }`, []byte("xx"))
	f.Add(`rule r { strings: $h = { 4D [1-3] ( 5A | ?? 00 ) } condition: #h > 0 }`, []byte("MZ\x00Z"))
	f.Fuzz(func(t *testing.T, src string, data []byte) {
		rs, err := Compile(src)
		if err == nil {
			Match(rs, data)
		}
	})
}
