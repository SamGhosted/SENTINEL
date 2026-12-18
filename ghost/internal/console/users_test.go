// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func TestUsersFromTheConsole(t *testing.T) {
	w, err := OpenWorkspace(t.TempDir(), "Labo")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	pw, uri, _ := w.Accounts.Create("sam", RoleAdmin)
	h := New(Config{Workspace: w})
	admin := login(t, h, "sam", credOf(pw, uri))
	if r := admin.do("POST", "/api/users/disable", map[string]any{"Name": "sam", "Disabled": true}); r.Code != 400 {
		t.Fatal("an administrator could disable their own account")
	}
	r := admin.do("POST", "/api/users", map[string]string{"Name": "ana", "Role": "analyste"})
	var e enrolment
	_ = json.Unmarshal(r.Body.Bytes(), &e)
	if r.Code != 200 || e.Password == "" || !strings.HasPrefix(e.QR, "data:image/png;base64,") {
		t.Fatalf("create: %d %s", r.Code, r.Body)
	}
	code, _ := totp.GenerateCode(e.Key, time.Now())
	if _, err := w.Accounts.Check("ana", e.Password, code, time.Now()); err != nil {
		t.Fatalf("new account cannot log in: %v", err)
	}
	r = admin.do("POST", "/api/users/reset", map[string]string{"Name": "ana"})
	var e2 enrolment
	_ = json.Unmarshal(r.Body.Bytes(), &e2)
	if r.Code != 200 || e2.Password == e.Password {
		t.Fatalf("reset: %d %s", r.Code, r.Body)
	}
	if _, err := w.Accounts.Check("ana", e.Password, code, time.Now()); err == nil {
		t.Fatal("old password still works after a reset")
	}
	if r = admin.do("POST", "/api/users/disable", map[string]any{"Name": "ana", "Disabled": true}); r.Code != 200 {
		t.Fatalf("disable: %d %s", r.Code, r.Body)
	}
	code2, _ := totp.GenerateCode(e2.Key, time.Now())
	if _, err := w.Accounts.Check("ana", e2.Password, code2, time.Now()); err == nil {
		t.Fatal("disabled account logs in")
	}
}
