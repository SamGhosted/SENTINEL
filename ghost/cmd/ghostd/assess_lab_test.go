// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/netmap"
)

// TestAssessLabWeakWebServer replays the laboratory of the 2026-11-22 audit
// (AUD-02): a clear-text web server that announces its software and version
// must not end in a reassuring "nothing found". It binds the TEST-NET address
// 192.0.2.2:8080 and is skipped where that address is not available.
func TestAssessLabWeakWebServer(t *testing.T) {
	const host = "192.0.2.2"
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "8080"))
	if err != nil {
		t.Skipf("cannot listen on %s:8080: %v", host, err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "SimpleHTTP/0.6 Python/3.12.3")
		_, _ = w.Write([]byte("<html><title>Directory listing for /</title></html>"))
	}), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	iso, err := assessIsolation("off", io.Discard) // the test binary is not an engine child
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	res, _, err := runAssess(context.Background(), assessRunOptions{
		DataDir: t.TempDir(), Operator: "auditeur", Chunks: []netip.Prefix{netip.MustParsePrefix(host + "/32")},
		Ports: []int{8080}, Isolation: iso, Now: now, Note: t.Logf,
	})
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]bool{}
	for _, f := range res.Findings {
		rules[f.Rule] = true
	}
	if !rules[netmap.RuleClearTextWeb] || !rules[netmap.RuleVersionDisclosed] {
		t.Fatalf("findings: %v; want clear-text web and version disclosed", rules)
	}
	sum := assessSummary(res, "auditeur", now, "report.md")
	if strings.Contains(sum, "Rien de préoccupant") || !strings.Contains(sum, "CE QUI N'A PAS ÉTÉ VÉRIFIÉ") {
		t.Errorf("summary still reassures or hides what was not checked:\n%s", sum)
	}
	if !strings.Contains(sum, "sans chiffrement") {
		t.Errorf("summary does not explain the clear-text site:\n%s", sum)
	}
	t.Log("\n" + sum)
}
