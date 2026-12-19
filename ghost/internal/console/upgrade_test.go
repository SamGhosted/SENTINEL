// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpgradeFromTheConsole(t *testing.T) {
	dir := t.TempDir()
	w, err := OpenWorkspace(dir, "Labo")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	vf := filepath.Join(t.TempDir(), "VERSION")
	os.WriteFile(vf, []byte("0.1.0\n"), 0o644)
	gh := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Write([]byte(`[
 {"tag_name":"ghost-v0.3.0","prerelease":true,"assets":[]},
 {"tag_name":"sentinel-v9.0.0","assets":[]},
 {"tag_name":"ghost-v0.2.0","published_at":"2026-12-20T10:00:00Z","body":"notes","assets":[{"name":"SHA256SUMS"},{"name":"SHA256SUMS.sig"},{"name":"ghost_0.2.0_amd64.deb"}]},
 {"tag_name":"ghost-v0.1.5","assets":[]}]`))
	}))
	defer gh.Close()
	oldV, oldU := versionFile, releasesURL
	versionFile, releasesURL = vf, gh.URL
	t.Cleanup(func() { versionFile, releasesURL = oldV, oldU })

	pw, uri, _ := w.Accounts.Create("sam", RoleAdmin)
	apw, auri, _ := w.Accounts.Create("ana", RoleAnalyst)
	h := New(Config{Workspace: w})
	admin := login(t, h, "sam", credOf(pw, uri))
	analyst := login(t, h, "ana", credOf(apw, auri))

	var st UpgradeStatus
	json.Unmarshal(admin.do("GET", "/api/upgrade?check=1", nil).Body.Bytes(), &st)
	if st.Installed != "0.1.0" || st.Latest == nil || st.Latest.Version != "0.2.0" || !st.Newer || !st.Latest.Signed || !st.Latest.Package {
		t.Fatalf("%+v %+v", st, st.Latest)
	}
	if r := analyst.do("POST", "/api/upgrade", map[string]string{"version": "0.2.0"}); r.Code != 403 {
		t.Fatalf("an analyst requested an update: %d", r.Code)
	}
	for _, bad := range []string{"0.1.0", "0.0.9", "../x", "0.2.0; rm"} {
		if r := admin.do("POST", "/api/upgrade", map[string]string{"version": bad}); r.Code == 200 {
			t.Fatalf("%q accepted", bad)
		}
	}
	if r := admin.do("POST", "/api/upgrade", map[string]string{"version": "0.2.0"}); r.Code != 200 {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
	raw, err := os.ReadFile(filepath.Join(dir, "mise-a-jour", "demande.json"))
	if err != nil || !strings.Contains(string(raw), `"version":"0.2.0"`) {
		t.Fatalf("request: %s %v", raw, err)
	}
	json.Unmarshal(admin.do("GET", "/api/upgrade", nil).Body.Bytes(), &st)
	if st.Pending != "0.2.0" {
		t.Fatalf("pending: %+v", st)
	}
}
