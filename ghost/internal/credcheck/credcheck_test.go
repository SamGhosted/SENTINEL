// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package credcheck

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

// fakeDoer records the request and returns a scripted response.
type fakeDoer struct {
	status int
	gotURL string
	gotHdr http.Header
	err    error
}

func (f *fakeDoer) Do(r *http.Request) (*http.Response, error) {
	f.gotURL = r.URL.String()
	f.gotHdr = r.Header.Clone()
	if f.err != nil {
		return nil, f.err
	}
	return &http.Response{StatusCode: f.status, Body: io.NopCloser(strings.NewReader("{}"))}, nil
}

const ghSecret = "ghp_examplesecrettokenvalue000000000000"

func TestGitHubAliveDeadUnknown(t *testing.T) {
	cases := []struct {
		status int
		want   Status
	}{
		{200, Alive}, {401, Dead}, {403, Dead}, {500, Unknown},
	}
	for _, c := range cases {
		d := &fakeDoer{status: c.status}
		r := (&Checker{HTTP: d}).Check(context.Background(), GitHub, ghSecret)
		if r.Status != c.want {
			t.Fatalf("status %d: want %s, got %s (%s)", c.status, c.want, r.Status, r.Detail)
		}
		// Read-only endpoint allowlist and auth header.
		if d.gotURL != "https://api.github.com/user" {
			t.Fatalf("unexpected URL %q", d.gotURL)
		}
		if d.gotHdr.Get("Authorization") != "Bearer "+ghSecret {
			t.Fatalf("missing/incorrect auth header")
		}
	}
}

func TestSecretNeverLeaks(t *testing.T) {
	d := &fakeDoer{status: 200}
	r := (&Checker{HTTP: d}).Check(context.Background(), GitHub, ghSecret)
	if strings.Contains(r.Detail, ghSecret) || strings.Contains(r.Hint, ghSecret) {
		t.Fatal("the secret must never appear in Detail or Hint")
	}
	if r.Hint != "gh***" {
		t.Fatalf("hint should be masked, got %q", r.Hint)
	}
}

func TestFailClosed(t *testing.T) {
	// No client: not run, Unknown (never Alive).
	if r := (&Checker{}).Check(context.Background(), GitHub, ghSecret); r.Status != Unknown {
		t.Fatalf("no client must be Unknown, got %s", r.Status)
	}
	// Transport error: Unknown, and the error text is not echoed.
	d := &fakeDoer{err: io.ErrUnexpectedEOF}
	r := (&Checker{HTTP: d}).Check(context.Background(), GitHub, ghSecret)
	if r.Status != Unknown {
		t.Fatalf("transport error must be Unknown, got %s", r.Status)
	}
	// Empty secret: Unknown, no call attempted.
	d2 := &fakeDoer{status: 200}
	if r := (&Checker{HTTP: d2}).Check(context.Background(), GitHub, "  "); r.Status != Unknown || d2.gotURL != "" {
		t.Fatalf("empty secret must not call out: status=%s url=%q", r.Status, d2.gotURL)
	}
}

func TestUnsupportedProviderMakesNoCall(t *testing.T) {
	d := &fakeDoer{status: 200}
	r := (&Checker{HTTP: d}).Check(context.Background(), Provider("aws"), "AKIA...")
	if r.Status != Unsupported {
		t.Fatalf("want Unsupported, got %s", r.Status)
	}
	if d.gotURL != "" {
		t.Fatal("an unsupported provider must trigger no HTTP call")
	}
}

func TestSlackNotDecisiveOn200(t *testing.T) {
	d := &fakeDoer{status: 200}
	r := (&Checker{HTTP: d}).Check(context.Background(), Slack, "xoxb-example-000000000000")
	if r.Status != Unknown {
		t.Fatalf("Slack 200 is not decisive without the body; want Unknown, got %s", r.Status)
	}
	if r.Confirms() {
		t.Fatal("Unknown must not confirm")
	}
}

func TestProviderFromRule(t *testing.T) {
	for rule, want := range map[string]Provider{
		"SECRET-GITHUB": GitHub, "SECRET-GITLAB": GitLab, "SECRET-SLACK": Slack, "SECRET-STRIPE": Stripe,
	} {
		if p, ok := ProviderFromRule(rule); !ok || p != want {
			t.Fatalf("%s -> %v,%v", rule, p, ok)
		}
	}
	for _, rule := range []string{"SECRET-AWS", "SECRET-GOOGLE", "SECRET-JWT", "SECRET-PRIVATE-KEY", "x"} {
		if _, ok := ProviderFromRule(rule); ok {
			t.Fatalf("%s should have no supported endpoint", rule)
		}
	}
}
