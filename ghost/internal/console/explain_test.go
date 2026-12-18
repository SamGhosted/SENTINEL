// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import "testing"

func TestExplainError(t *testing.T) {
	c, n, who := explainError("address 10.0.0.9 is outside every proven IP range of the mandate")
	if c == "" || n == "" || who != whoMandate || looksEnglish(c) {
		t.Fatalf("scope refusal: %q %q %q", c, n, who)
	}
	c, n, who = explainError("approval: some brand new refusal")
	if looksEnglish(c) || n == "" || who == "" {
		t.Fatalf("unknown English message must be introduced in French: %q %q %q", c, n, who)
	}
	if c, _, _ := explainError("réseau non confirmé"); c != "réseau non confirmé" {
		t.Fatalf("French messages are kept: %q", c)
	}
}
