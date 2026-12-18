// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package notify

import (
	"bytes"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// FuzzOutgoing: whatever an alert carries (title, organization, entity
// from observed data), the e-mail keeps its six headers, each on one line,
// and the chat text holds no control sequence of its format.
func FuzzOutgoing(f *testing.F) {
	f.Add("Repeated failures", "acme", "<!channel>")
	f.Add("x\r\nBcc: evil@example.com", "a\nb", "\r\n.\r\n")
	f.Fuzz(func(t *testing.T, title, org, entity string) {
		m := Message{Alert: "a1", Rule: "r", Title: title, Severity: "high", Org: org,
			Entity: &monitor.Key{Kind: monitor.EntityUser, Value: entity}}
		e := &Email{from: "ghost@acme.example", to: []string{"soc@acme.example"}, now: now}
		head, _, ok := bytes.Cut(e.compose(m), []byte("\r\n\r\n"))
		if !ok {
			t.Fatal("no header end")
		}
		lines := strings.Split(string(head), "\r\n")
		if len(lines) != 6 {
			t.Fatalf("%d header lines: %q", len(lines), head)
		}
		for _, l := range lines {
			if strings.ContainsAny(l, "\r\n") {
				t.Fatalf("%q", l)
			}
		}
		if txt := chatEscape.Replace(m.Text()); strings.ContainsAny(txt, "<>") {
			t.Fatalf("%q", txt)
		}
	})
}
