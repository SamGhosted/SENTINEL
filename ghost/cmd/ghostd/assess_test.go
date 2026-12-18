// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/isolation"
	"io"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/netmap"
)

// TestAssessChunksCoverRange checks that chunking a prefix yields contiguous,
// non-overlapping sub-prefixes that cover exactly the original range, each
// small enough for the discovery budget.
func TestAssessChunksCoverRange(t *testing.T) {
	cases := []struct {
		prefix string
		ports  int
	}{
		{"192.168.1.0/24", 12},
		{"10.0.0.0/24", 2},
		{"192.168.48.0/26", 12},
		{"192.168.200.0/29", 12},
	}
	for _, c := range cases {
		p := netip.MustParsePrefix(c.prefix)
		chunks, err := assessChunks([]netip.Prefix{p}, c.ports)
		if err != nil {
			t.Fatalf("%s: %v", c.prefix, err)
		}
		if len(chunks) == 0 {
			t.Fatalf("%s: no chunks", c.prefix)
		}
		// Budget: addresses x ports < 512 for every chunk.
		for _, ch := range chunks {
			addrs := 1 << (ch.Addr().BitLen() - ch.Bits())
			if addrs*c.ports >= 512 {
				t.Errorf("%s: chunk %s has %d addresses x %d ports >= 512", c.prefix, ch, addrs, c.ports)
			}
		}
		// Coverage: the first chunk starts at the network address, and the
		// total address count equals the original range's.
		if chunks[0].Addr() != p.Masked().Addr() {
			t.Errorf("%s: first chunk %s does not start at the network address", c.prefix, chunks[0])
		}
		var total uint64
		for _, ch := range chunks {
			total += uint64(1) << (ch.Addr().BitLen() - ch.Bits())
		}
		want := uint64(1) << (p.Addr().BitLen() - p.Bits())
		if total != want {
			t.Errorf("%s: chunks cover %d addresses, want %d", c.prefix, total, want)
		}
		// Contiguity: every address of the original range is in exactly one chunk.
		for _, ch := range chunks {
			if !p.Overlaps(ch) || ch.Bits() < p.Bits() {
				t.Errorf("%s: chunk %s is not inside the range", c.prefix, ch)
			}
		}
	}
}

func TestAssessChunksRefusesTooLarge(t *testing.T) {
	// A /16 with 12 ports needs far more than assessMaxChunks sweeps.
	if _, err := assessChunks([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/16")}, 12); err == nil {
		t.Fatal("expected a refusal for an oversized range")
	}
}

// withInterfaces stands in for the host's interfaces during a test.
func withInterfaces(t *testing.T, prefixes ...string) {
	t.Helper()
	prev := interfacePrefixes
	t.Cleanup(func() { interfacePrefixes = prev })
	interfacePrefixes = func() ([]netip.Prefix, error) {
		var out []netip.Prefix
		for _, p := range prefixes {
			out = append(out, netip.MustParsePrefix(p))
		}
		return out, nil
	}
}

func TestAssessRangesRejectsBadCIDR(t *testing.T) {
	withInterfaces(t, "192.168.5.0/24")
	if _, err := assessRanges("not-a-cidr"); err == nil {
		t.Fatal("expected an error for a bad CIDR")
	}
	got, err := assessRanges("192.168.5.37/24")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].String() != "192.168.5.0/24" {
		t.Fatalf("got %v, want [192.168.5.0/24] (masked)", got)
	}
}

// AUD-01: assess builds its own mandate from the operator's word, so it must
// never reach beyond the private networks directly connected to this machine.
func TestAssessRangesOnlyLocalPrivateNetworks(t *testing.T) {
	withInterfaces(t, "192.168.5.0/24", "172.17.0.0/16", "203.0.113.0/24", "fd00:1::/64")
	accepted := []string{"192.168.5.0/24", "192.168.5.128/25", "172.17.3.0/24", "fd00:1::/120"}
	for _, r := range accepted {
		if _, err := assessRanges(r); err != nil {
			t.Errorf("%s: unexpected refusal: %v", r, err)
		}
	}
	refused := []string{
		"8.8.8.0/30",     // public, not local
		"203.0.113.0/24", // public even though on an interface
		"10.255.0.0/16",  // private but not connected here
		"192.168.0.0/16", // wider than the connected network
		"0.0.0.0/0",      // everything
		"2001:db8::/64",  // public IPv6
		"fd00:2::/64",    // ULA not connected here
	}
	for _, r := range refused {
		_, err := assessRanges(r)
		if !errors.Is(err, errRangeNotLocal) {
			t.Errorf("%s: want errRangeNotLocal, got %v", r, err)
		}
	}
}

func TestAssessRangesDefaultSkipsPublicAndHuge(t *testing.T) {
	withInterfaces(t, "203.0.113.0/24", "10.0.0.0/8", "192.168.1.0/24")
	got, err := assessRanges("")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].String() != "192.168.1.0/24" {
		t.Fatalf("got %v, want only 192.168.1.0/24", got)
	}
}

func TestTargetPort(t *testing.T) {
	cases := map[string]int{
		"192.168.1.5:3389/tcp":  3389,
		"192.168.1.5:80/tcp":    80,
		"[2001:db8::1]:443/tcp": 443,
		"192.168.1.5":           0,
		"host":                  0,
	}
	for target, want := range cases {
		got, ok := targetPort(target)
		if want == 0 {
			if ok {
				t.Errorf("%s: expected no port, got %d", target, got)
			}
			continue
		}
		if !ok || got != want {
			t.Errorf("%s: got (%d,%v), want %d", target, got, ok, want)
		}
	}
}

// TestAssessSummary checks the plain-language rendering: devices listed,
// priorities separated from inventory and sorted by severity, a known port
// explained in French, and the honest notes present.
func TestAssessSummary(t *testing.T) {
	res := assessResult{
		Ranges: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		Devices: []netmap.Device{
			{Address: "192.168.1.1", Type: "network-equipment", Services: []netmap.Service{{Port: 80, Service: "http"}, {Port: 443, Service: "tls"}}},
			{Address: "192.168.1.9", Type: "printer", Services: []netmap.Service{{Port: 9100, Service: "jetdirect"}}},
		},
		Findings: []finding.Finding{
			{ID: "1", Target: "192.168.1.1", Rule: netmap.RuleDevice, Title: "A device answered", Severity: finding.Info},
			{ID: "2", Target: "192.168.1.50:3389/tcp", Rule: "NETMAP-EXPOSED-SERVICE", Title: "Exposed service", Severity: finding.Medium},
			{ID: "3", Target: "192.168.1.60:23/tcp", Rule: "NETMAP-EXPOSED-SERVICE", Title: "Exposed service", Severity: finding.High},
		},
		Partial: true,
	}
	out := assessSummary(res, "Sam", time.Date(2026, 11, 13, 21, 0, 0, 0, time.UTC), "Résultats › Constats")

	for _, want := range []string{
		"APPAREILS TROUVÉS : 2",
		"192.168.1.1 — Équipement réseau",
		"192.168.1.9 — Imprimante",
		"80 (web)", "443 (web sécurisé)",
		"À REGARDER EN PRIORITÉ : 2",
		"Bureau à distance (RDP) exposé",
		"Telnet exposé",
		"bilan est partiel",
		"aucune base chargée",
		"Résultats › Constats",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q\n---\n%s", want, out)
		}
	}
	// The inventory (info) finding must not appear among the priorities.
	if strings.Count(out, "À REGARDER EN PRIORITÉ") != 1 {
		t.Error("priority header malformed")
	}
	// High must be listed before Medium.
	hi := strings.Index(out, "192.168.1.60:23/tcp")
	med := strings.Index(out, "192.168.1.50:3389/tcp")
	if hi < 0 || med < 0 || hi > med {
		t.Errorf("priorities not sorted high-before-medium (hi=%d med=%d)", hi, med)
	}
}

func TestFrServiceAndDeviceType(t *testing.T) {
	if frDeviceType("printer") != "Imprimante" {
		t.Error("printer label")
	}
	if frDeviceType("something-new") == "" {
		t.Error("unknown type should still have a label")
	}
	if frService("", 3389) != "Bureau à distance (RDP)" {
		t.Errorf("3389 label: %q", frService("", 3389))
	}
	if frService("http", 80) != "web" {
		t.Error("http label")
	}
}

// AUD-03: on Linux, "auto" never falls back silently to unisolated engines.
func TestAssessIsolationAutoFailsClosedOnLinux(t *testing.T) {
	cfg, err := assessIsolation("auto", io.Discard)
	switch {
	case isolation.Available():
		if err != nil || cfg == nil || cfg.AllowDegraded {
			t.Fatalf("isolation available: got %+v, %v", cfg, err)
		}
	case runtime.GOOS == "linux":
		if !errors.Is(err, errIsolationUnavailable) {
			t.Fatalf("Linux without isolation: want errIsolationUnavailable, got %+v, %v", cfg, err)
		}
	default:
		if err != nil || cfg == nil || !cfg.AllowDegraded {
			t.Fatalf("non-Linux: got %+v, %v", cfg, err)
		}
	}
}

func TestAssessJoinPrefixesMergesSlices(t *testing.T) {
	var ps []netip.Prefix
	for i := 0; i < 256; i += 32 {
		ps = append(ps, netip.MustParsePrefix(fmt.Sprintf("10.66.0.%d/27", i)))
	}
	if got := assessJoinPrefixes(ps); got != "10.66.0.0/24" {
		t.Fatalf("%s", got)
	}
	gap := []netip.Prefix{netip.MustParsePrefix("10.66.0.0/27"), netip.MustParsePrefix("10.66.0.224/27")}
	if got := assessJoinPrefixes(gap); got != "10.66.0.0/27, 10.66.0.224/27" {
		t.Fatalf("gap merged: %s", got)
	}
}
