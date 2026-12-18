// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestDemoNeverBesideRealData: a demonstration is created only in an empty
// or new directory, never in a real workspace (A7).
func TestDemoNeverBesideRealData(t *testing.T) {
	real, err := OpenWorkspace(t.TempDir(), "Client réel")
	if err != nil {
		t.Fatal(err)
	}
	defer real.Close()
	if err := PrepareDemo(real.Dir, time.Now()); err == nil || IsDemo(real.Dir) {
		t.Fatalf("a real workspace became a demonstration: %v", err)
	}
	if _, err := FillDemo(real, time.Now()); err == nil {
		t.Fatal("fictitious data put in a real workspace")
	}
	dir := filepath.Join(t.TempDir(), "demo")
	if err := PrepareDemo(dir, time.Now()); err != nil || !IsDemo(dir) {
		t.Fatalf("new directory: %v", err)
	}
	if err := PrepareDemo(dir, time.Now()); err != nil {
		t.Fatalf("an existing demonstration is reopened: %v", err)
	}
}

func demoServer(t *testing.T) (*Workspace, *client) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "demo")
	if err := PrepareDemo(dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	w, err := OpenWorkspace(dir, DemoOrg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	if fresh, err := FillDemo(w, time.Now()); err != nil || !fresh {
		t.Fatalf("fill: %v %v", fresh, err)
	}
	if fresh, err := FillDemo(w, time.Now()); err != nil || fresh {
		t.Fatalf("filled twice: %v %v", fresh, err)
	}
	pw, uri, err := w.Accounts.Create("demo", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(uri)
	// A daemon socket given by mistake is ignored: a demonstration never
	// reaches ghostd.
	h := New(Config{Workspace: w, DaemonSock: filepath.Join(t.TempDir(), "absent.sock")})
	return w, login(t, h, "demo", [2]string{pw, u.Query().Get("secret")})
}

// TestDemoScreens: the demonstration fills the screens (inventory, findings,
// alerts, simulated responses, source health) and says what it is.
func TestDemoScreens(t *testing.T) {
	w, c := demoServer(t)
	if n := len(w.Inventory().List()); n != 4 {
		t.Fatalf("inventory: %d devices", n)
	}
	if n := len(w.ConfigReports()); n != 4 {
		t.Fatalf("configuration reports: %d", n)
	}
	for path, want := range map[string]string{
		"/api/demo":                       `"demo":true`,
		"/api/me":                         `"demo":true`,
		"/api/inventory":                  "PC-COMPTA-01",
		"/api/findings":                   "srv-web-01",
		"/api/daemon/blue/alerts":         "ghost.auth.bruteforce",
		"/api/daemon/blue/sources/health": `"blind":1`,
		"/api/blue/responses":             "awaiting_approval",
	} {
		r := c.do("GET", path, nil)
		if r.Code != 200 || !strings.Contains(r.Body.String(), want) {
			t.Errorf("%s: %d %.300s", path, r.Code, r.Body)
		}
	}
	var me map[string]any
	_ = json.Unmarshal(c.do("GET", "/api/me", nil).Body.Bytes(), &me)
	if me["org"] != DemoOrg || me["daemon"] != true {
		t.Fatalf("me: %v", me)
	}
}

// TestDemoRefusesChanges: nothing enters a demonstration and nothing leaves
// it: imports, actions and responses are refused; logging out works.
func TestDemoRefusesChanges(t *testing.T) {
	w, c := demoServer(t)
	before, _ := os.ReadDir(filepath.Join(w.Dir, "exports"))
	for _, p := range []string{"/api/upload", "/api/blue/respond", "/api/domain", "/api/report", "/api/hosts/retire", "/api/oncall/ack"} {
		r := c.do("POST", p, map[string]string{"id": "demo-r1"})
		if r.Code != 403 || !strings.Contains(r.Body.String(), "Démonstration") {
			t.Errorf("%s: %d %s", p, r.Code, r.Body)
		}
	}
	after, _ := os.ReadDir(filepath.Join(w.Dir, "exports"))
	if len(after) != len(before) {
		t.Fatal("an export entered the demonstration")
	}
	if r := c.do("POST", "/api/logout", nil); r.Code >= 400 {
		t.Fatalf("logout: %d %s", r.Code, r.Body)
	}
}

// TestRealWorkspaceIsNotDemo: a real workspace says so.
func TestRealWorkspaceIsNotDemo(t *testing.T) {
	_, h, users := setup(t)
	c := login(t, h, "sam", users["sam"])
	if r := c.do("GET", "/api/demo", nil); !strings.Contains(r.Body.String(), `"demo":false`) {
		t.Fatalf("%s", r.Body)
	}
}
