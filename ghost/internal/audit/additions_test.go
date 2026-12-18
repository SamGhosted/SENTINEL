// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package audit

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestAppendRequiresActorAndKind(t *testing.T) {
	l, _ := OpenFileLedger(t.TempDir(), Options{})
	defer l.Close()
	for _, e := range []Event{{Kind: "k"}, {Actor: "a"}} {
		if _, err := l.Append(ctx, e); err == nil {
			t.Fatalf("%+v accepted", e)
		}
	}
}

func TestRotateWithoutDurableDirectoryDisablesLedger(t *testing.T) {
	dir := t.TempDir()
	l, _ := OpenFileLedger(dir, Options{SegmentSize: 1})
	defer l.Close()
	if _, err := l.Append(ctx, ev(1)); err != nil {
		t.Fatal(err)
	}
	syncDir = func(string) error { return errors.New("injected") }
	defer func() { syncDir = syncDirectory }()
	if _, err := l.Append(ctx, ev(2)); err == nil {
		t.Fatal("append succeeded although the new segment is not durable")
	}
	syncDir = syncDirectory
	_, err := l.Append(ctx, ev(3))
	if err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("ledger not disabled: %v", err)
	}
}

func TestReadVerified(t *testing.T) {
	dir, s := build(t, 10, 4, false)
	var seqs []uint64
	r, err := ReadVerified(dir, keys(s), nil, func(e Entry) error { seqs = append(seqs, e.Seq); return nil })
	if err != nil || len(seqs) != 10 || seqs[9] != 10 || r.UnanchoredEntries != 2 {
		t.Fatalf("%v %v %+v", seqs, err, r)
	}
	stop := errors.New("enough")
	if _, err := ReadVerified(dir, keys(s), nil, func(Entry) error { return stop }); err != stop {
		t.Fatalf("callback error lost: %v", err)
	}
	if _, err := ReadVerified(dir, keys(newKey(t)), nil, func(Entry) error { t.Fatal("entry from unverified ledger"); return nil }); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestReadVerifiedDetectsChangeAfterVerification(t *testing.T) {
	for name, attack := range map[string]func(t *testing.T, dir string){
		"rewrite": func(t *testing.T, dir string) {
			lines := readFileLines(t, seg(dir, 5))
			lines[1] = strings.Replace(lines[1], `"actor":"tester"`, `"actor":"mallory"`, 1)
			writeLines(t, seg(dir, 5), lines)
		},
		"truncate": func(t *testing.T, dir string) {
			writeLines(t, seg(dir, 5), readFileLines(t, seg(dir, 5))[:1])
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, s := build(t, 8, 8, false)
			var seen []Entry
			_, err := ReadVerified(dir, keys(s), nil, func(e Entry) error {
				if e.Seq == 1 {
					attack(t, dir) // between the verification and the read
				}
				seen = append(seen, e)
				return nil
			})
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("got %v", err)
			}
			for _, e := range seen {
				if e.Event.Actor == "mallory" {
					t.Fatal("unverified content delivered")
				}
			}
		})
	}
}

func TestEntryJSONIsStrict(t *testing.T) {
	dir, _ := build(t, 1, 1, true)
	line := readFileLines(t, seg(dir, 1))[0]
	var e Entry
	if err := json.Unmarshal([]byte(line), &e); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(e)
	if string(b) != line {
		t.Fatalf("round trip changed the entry:\n%s\n%s", b, line)
	}
	dup := strings.Replace(line, `"seq":1`, `"seq":1,"seq":1`, 1)
	if err := json.Unmarshal([]byte(dup), &e); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v", err)
	}
}
