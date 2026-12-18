// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apicu

import (
	"net/netip"
	"testing"
	"time"
)

// TestPolicyLiftsBans: a signed policy naming an address lifts its ban when
// installed, without touching the others (lab correction C21).
func TestPolicyLiftsBans(t *testing.T) {
	now := time.Now()
	bans := NewBans(10)
	a, b := netip.MustParseAddr("10.66.0.10"), netip.MustParseAddr("10.66.0.99")
	bans.Ban(a, time.Hour, "trap", now)
	bans.Ban(b, time.Hour, "trap", now)
	ag := &Agent{ID: "web", Chain: NewChain(nil, nil, NewQueue(10)), Bans: bans}
	p := DefaultPolicy("web", false)
	p.Version = 2
	p.Network.Unban = []string{"10.66.0.10"}
	if err := ag.install(p, nil); err != nil {
		t.Fatal(err)
	}
	if ok, _ := bans.Banned(a, now); ok {
		t.Fatal("ban not lifted")
	}
	if ok, _ := bans.Banned(b, now); !ok {
		t.Fatal("another ban lifted")
	}
	p.Network.Unban = []string{"not an address"}
	if _, err := Build(p, bans); err == nil {
		t.Fatal("invalid unban accepted")
	}
}
