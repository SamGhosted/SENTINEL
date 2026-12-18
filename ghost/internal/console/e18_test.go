// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"net/url"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
)

// E18: a login with the local emergency account is journaled apart and
// alerted.
func TestBreakGlassLogin(t *testing.T) {
	w, err := OpenWorkspace(t.TempDir(), "Exemple SARL")
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	pw, uri, _ := w.Accounts.Create("secours", RoleAdmin)
	u, _ := url.Parse(uri)
	if err := w.Accounts.SetBreakGlass("secours", true); err != nil {
		t.Fatal(err)
	}
	if err := w.Accounts.SetBreakGlass("nobody", true); err == nil {
		t.Fatal("unknown account marked")
	}
	sim := &notify.Simulated{}
	h := New(Config{Workspace: w, Channels: map[string]notify.Channel{"simulated": sim}})
	c := login(t, h, "secours", [2]string{pw, u.Query().Get("secret")})
	if m := sim.Messages(); len(m) != 1 || m[0].Severity != "high" || !strings.Contains(m[0].Title, "secours") {
		t.Fatalf("%+v", m)
	}
	if j := c.do("GET", "/api/journal", nil); !strings.Contains(j.Body.String(), "console.login.breakglass") {
		t.Fatal("not journaled apart")
	}
}
