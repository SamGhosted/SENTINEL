// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ransomready

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var (
	ctx = context.Background()
	now = time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
)

func write(t *testing.T, v any) string {
	p := filepath.Join(t.TempDir(), "out.json")
	b, _ := json.Marshal(v)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDriversAndBackupCheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api2/json/admin/datastore":
			if r.Header.Get("Authorization") != "PBSAPIToken=ghost@pbs!audit:s3cret" {
				w.WriteHeader(401)
				return
			}
			_, _ = w.Write([]byte(`{"data":[{"store":"main"},{"store":"usb"}]}`))
		case r.URL.Path == "/api2/json/admin/datastore/main/snapshots":
			_, _ = w.Write([]byte(`{"data":[{"backup-type":"vm","backup-id":"100","backup-time":` + itoa(now.Add(-5*time.Hour).Unix()) + `,"files":[{"crypt-mode":"encrypt"}]},` +
				`{"backup-type":"vm","backup-id":"101","backup-time":` + itoa(now.Add(-72*time.Hour).Unix()) + `,"files":[{"crypt-mode":"none"}]},` +
				`{"backup-type":"vm","backup-id":"100","backup-time":` + itoa(now.Add(-time.Hour).Unix()) + `,"files":[{"crypt-mode":"encrypt"}],"verification":{"state":"failed"}}]}`))
		case r.URL.Path == "/api2/json/admin/datastore/usb/snapshots":
			_, _ = w.Write([]byte(`{"data":[{"backup-type":"host","backup-id":"srv","backup-time":` + itoa(now.Add(-20*time.Hour).Unix()) + `,"files":[{"crypt-mode":"encrypt"}]}]}`))
		case r.URL.Path == "/api/oauth2/token":
			_ = r.ParseForm()
			if r.Form.Get("password") != "pw" {
				w.WriteHeader(401)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"tok"}`))
		case r.URL.Path == "/api/v1/jobs/states":
			_, _ = w.Write([]byte(`{"data":[{"name":"Serveurs","lastRun":"` + now.Add(-3*time.Hour).Format(time.RFC3339) + `","lastResult":"Success"},{"name":"Postes","lastRun":"` + now.Add(-time.Hour).Format(time.RFC3339) + `","lastResult":"Failed"}]}`))
		case r.URL.Path == "/webapi/entry.cgi" && r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`{"success":true,"data":{"sid":"x"}}`))
		case r.URL.Path == "/webapi/entry.cgi":
			_, _ = w.Write([]byte(`{"success":true,"data":{"task_list":[{"name":"NAS vers C2","last_bkp_time":"` + now.Add(-2*time.Hour).Format("2006/01/02 15:04") + `","last_bkp_result":"done","is_encrypted":true}]}}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	restic := write(t, []map[string]any{{"time": now.Add(-10 * time.Hour), "hostname": "lnx", "paths": []string{"/srv"}}})
	borg := write(t, map[string]any{"archives": []map[string]string{{"name": "a", "time": now.Add(-30 * time.Hour).Format("2006-01-02T15:04:05.000000")}}, "encryption": map[string]string{"mode": "none"}})
	s3 := write(t, map[string]any{"bucket": "ghost-backups", "last_modified": now.Add(-4 * time.Hour),
		"object_lock": map[string]any{"ObjectLockConfiguration": map[string]any{"ObjectLockEnabled": "Enabled", "Rule": map[string]any{"DefaultRetention": map[string]any{"Mode": "COMPLIANCE", "Days": 30}}}},
		"encryption":  map[string]any{"ServerSideEncryptionConfiguration": map[string]any{"Rules": []any{map[string]any{"x": 1}}}}})
	drivers := []Driver{PBS{Base: srv.URL, Token: "ghost@pbs!audit:s3cret", Isolated: []string{"usb"}}, Veeam{Base: srv.URL, User: "u", Password: "pw"},
		Synology{Base: srv.URL, User: "u", Password: "pw"}, Restic{Path: restic, Repo: "rest:https://backup"}, Borg{Path: borg, Repo: "borg-nas"}, S3{Path: s3}}
	r := CheckBackups(ctx, drivers, 0, now)
	if len(r.Errors) != 0 || len(r.Checks) != 9 || !r.AnyIsolated || r.AllRecent || r.AllEncrypt {
		t.Fatalf("%+v", r)
	}
	by := map[string]Check{}
	for _, c := range r.Checks {
		by[c.Name] = c
	}
	// The failed verification does not count; vm/101 is 3 days old and clear.
	if c := by["main/vm/100"]; !c.Recent || !c.LastOK.Equal(now.Add(-5*time.Hour)) || c.Encrypted != Yes {
		t.Fatalf("%+v", c)
	}
	if c := by["main/vm/101"]; c.Recent || c.Encrypted != No || len(c.Gaps) != 2 {
		t.Fatalf("%+v", c)
	}
	if by["usb/host/srv"].Isolated != Yes || by["ghost-backups"].Isolated != Yes || by["ghost-backups"].Encrypted != Yes {
		t.Fatal("isolation")
	}
	if c := by["Postes"]; !c.LastOK.IsZero() || c.Recent {
		t.Fatalf("a failed Veeam job counted: %+v", c)
	}
	if by["borg-nas"].Encrypted != No || by["NAS vers C2"].Encrypted != Yes {
		t.Fatal("encryption")
	}
	// Wrong token: an error without the secret; an http URL is refused.
	bad := CheckBackups(ctx, []Driver{PBS{Base: srv.URL, Token: "x!y:topsecret"}, PBS{Base: "http://pbs.example:8007", Token: "t"}}, 0, now)
	if len(bad.Errors) != 2 || strings.Contains(strings.Join(bad.Errors, " "), "topsecret") {
		t.Fatalf("%v", bad.Errors)
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

type jl struct{ kinds []string }

func (j *jl) j(_ context.Context, kind string, _ map[string]string) error {
	j.kinds = append(j.kinds, kind)
	return nil
}

func TestRestoreTestsAndScore(t *testing.T) {
	j := &jl{}
	path := filepath.Join(t.TempDir(), "restore.json")
	ts, err := OpenTests(path, j.j)
	if err != nil {
		t.Fatal(err)
	}
	rt, err := ts.Plan(ctx, now.Add(48*time.Hour), "serveur de fichiers", "ana", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.Plan(ctx, now, "", "ana", now); err == nil {
		t.Fatal("test without scope")
	}
	if _, err := ts.Record(ctx, rt.ID, true, 95*time.Minute, "restauré sur la VM de test", "ana", now.Add(49*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.Record(ctx, rt.ID, false, 0, "", "ana", now); err == nil {
		t.Fatal("recorded twice")
	}
	ts2, _ := OpenTests(path, j.j)
	if !ts2.LastSuccess().Equal(now.Add(49*time.Hour)) || len(j.kinds) != 2 {
		t.Fatalf("%v %v", ts2.LastSuccess(), j.kinds)
	}
	good := BackupReport{Checks: []Check{{Recent: true}}, AnyIsolated: true, AllRecent: true, AllEncrypt: true}
	full := Score(Inputs{Backups: good, LastRestore: now.AddDate(0, -1, 0), PrivAccounts: Yes, MFA: Yes, Segmentation: Yes, CriticalPatch: Yes, RecoveryPlan: Yes}, now)
	if full.Score != 100 || len(full.Actions) != 0 {
		t.Fatalf("%+v", full)
	}
	weak := Score(Inputs{Backups: BackupReport{Checks: []Check{{}}, AllEncrypt: true}, MFA: No, CriticalPatch: No, CriticalUnpatched: 3}, now)
	if weak.Score != 5 || len(weak.Actions) != 7 || weak.Actions[0].Priority != 1 || !strings.Contains(strings.Join(texts(weak.Actions), " "), "3 faiblesse") {
		t.Fatalf("%+v", weak)
	}
	plan := PlanTemplate("Exemple SARL", good, ts2.List(), weak, now)
	if !strings.Contains(plan, "# Plan de reprise") || !strings.Contains(plan, "serveur de fichiers") || !strings.Contains(plan, "**P1**") {
		t.Fatal(plan)
	}
}

func texts(as []Action) []string {
	var out []string
	for _, a := range as {
		out = append(out, a.Text)
	}
	return out
}

func TestDriversFromEnv(t *testing.T) {
	env := map[string]string{}
	get := func(k string) string { return env[k] }
	if ds, err := DriversFromEnv(get); err != nil || len(ds) != 0 {
		t.Fatal("nothing configured")
	}
	for name, e := range map[string]map[string]string{
		"pbs half":   {EnvPBSURL: "https://pbs.example:8007"},
		"pbs http":   {EnvPBSURL: "http://pbs.example:8007", EnvPBSToken: "a!b:c"},
		"veeam half": {EnvVeeamURL: "https://vbr.example", EnvVeeamUser: "u"},
		"restic":     {EnvResticFiles: "repo=x"},
	} {
		env = e
		if _, err := DriversFromEnv(get); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	env = map[string]string{EnvPBSURL: "https://pbs.example:8007", EnvPBSToken: "ghost@pbs!audit:s", EnvResticFiles: "repo=a,path=/x.json,isolated=1;repo=b,path=/y.json",
		EnvS3Files: "/s3.json"}
	if ds, err := DriversFromEnv(get); err != nil || len(ds) != 4 {
		t.Fatalf("%d %v", len(ds), err)
	}
}
