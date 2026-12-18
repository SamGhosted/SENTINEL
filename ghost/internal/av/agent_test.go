// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package av

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

type memJournal struct{ kinds []string }

func (m *memJournal) Append(_ context.Context, e audit.Event) (audit.Entry, error) {
	m.kinds = append(m.kinds, e.Kind)
	return audit.Entry{}, nil
}

type downJournal struct{}

func (downJournal) Append(context.Context, audit.Event) (audit.Entry, error) {
	return audit.Entry{}, errors.New("down")
}

func newAgent(t *testing.T) (*Agent, ed25519.PrivateKey, *[]string, *memJournal) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	watch := filepath.Join(dir, "tmp")
	os.MkdirAll(watch, 0o700)
	var sent []string
	j := &memJournal{}
	ob, err := OpenOutbox(filepath.Join(dir, "outbox"), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ob.Close() })
	a := &Agent{Cfg: Config{ID: "lnx", StateDir: dir, Watch: []string{watch}, FIM: []string{filepath.Join(dir, "etc")}}, Keys: []ed25519.PublicKey{pub}, Journal: j,
		Outbox: ob, Transport: &lineTransport{lines: &sent}, Host: "lnx"}
	a.Cfg.Defaults()
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	return a, priv, &sent, j
}

// TestEICARAndYARAOnAgent is E8's end criterion: an EICAR test file and a
// test YARA rule are detected by the agent, and the alert goes to Blue.
func TestEICARAndYARAOnAgent(t *testing.T) {
	a, priv, sent, j := newAgent(t)
	ctx := context.Background()
	// A signed pack with a test rule and a digest.
	p, err := SignPack(Pack{Version: 1, Issued: "2026-11-28", Rules: []string{`rule GHOST_Lab_Test { strings: $m = "ghost-lab-malware-marker" condition: $m }`},
		Hashes: map[string]string{strings.Repeat("ab", 32): "Lab.Known.Sample"}, Sources: []string{"laboratoire"}}, priv)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(p)
	if _, err := a.InstallPack(ctx, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := a.InstallPack(ctx, raw); err == nil {
		t.Fatal("same pack version installed twice (replay)")
	}
	w := a.Cfg.Watch[0]
	os.WriteFile(filepath.Join(w, "eicar.com"), []byte(eicar), 0o600)
	os.WriteFile(filepath.Join(w, "dropper.sh"), []byte("#!/bin/sh\n# ghost-lab-malware-marker\n"), 0o600)
	os.WriteFile(filepath.Join(w, "notes.txt"), []byte("rien"), 0o600)
	ds, err := a.WatchOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Flush(ctx, a.Outbox, a.Transport, 0); err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, d := range ds {
		names[d.Name] = true
	}
	if !names["EICAR_Test_File"] || !names["GHOST_Lab_Test"] || len(ds) != 3 { // EICAR by rule and by digest
		t.Fatalf("%+v", ds)
	}
	if len(*sent) != 3 || !strings.Contains((*sent)[0], " ghost-av - - - malware.detected id=ga-") || !strings.Contains((*sent)[0], " rule=") {
		t.Fatalf("%v", *sent)
	}
	// A second pass does not re-report unchanged files.
	if again, _ := a.WatchOnce(ctx); len(again) != 0 {
		t.Fatalf("re-reported: %+v", again)
	}
	if !strings.Contains(strings.Join(j.kinds, ","), "av.pack.install,av.detection") {
		t.Fatalf("journal %v", j.kinds)
	}
	// An older pack is refused.
	old, _ := SignPack(Pack{Version: 0, Rules: nil}, priv)
	rawOld, _ := json.Marshal(old)
	if _, err := a.InstallPack(ctx, rawOld); err == nil {
		t.Fatal("older pack installed")
	}
	// A pack from another key is refused.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	forged, _ := SignPack(Pack{Version: 9}, other)
	rawF, _ := json.Marshal(forged)
	if _, err := a.InstallPack(ctx, rawF); err == nil {
		t.Fatal("pack from an untrusted key installed")
	}
}

// approverKit holds the approvers' keys of a test and installs their
// signed list on the agent.
type approverKit struct {
	t     *testing.T
	keys  map[string]ed25519.PrivateKey // subject -> key
	roles map[string]string
}

func newApprovers(t *testing.T, a *Agent, console ed25519.PrivateKey, minClient int, revoked ...string) *approverKit {
	t.Helper()
	k := &approverKit{t: t, keys: map[string]ed25519.PrivateKey{}, roles: map[string]string{}}
	list := Approvers{MinApprovals: 2, MinClient: minClient, Version: int64(len(revoked) + 1)}
	for name, role := range map[string]string{"chef": RoleProvider, "rssi": RoleClient, "analyste1": RoleProvider, "stagiaire": RoleProvider} {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		k.keys[name], k.roles[name] = priv, role
		rev := false
		for _, r := range revoked {
			rev = rev || r == name
		}
		list.Keys = append(list.Keys, ApproverKey{KeyID: "k-" + name, PublicKey: base64.StdEncoding.EncodeToString(pub), Subject: name, Role: role, Revoked: rev})
	}
	sl, err := SignApprovers(list, console)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(sl)
	if _, err := a.InstallApprovers(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	return k
}

// approve signs the draft as name, with name's own key and role.
func (k *approverKit) approve(o Order, name string) Order {
	k.t.Helper()
	o, err := Approve(o, name, k.roles[name], "k-"+name, k.keys[name], time.Now().Add(time.Hour), time.Now())
	if err != nil {
		k.t.Fatal(err)
	}
	return o
}

func TestOrdersQuarantineAndRestore(t *testing.T) {
	a, priv, _, _ := newAgent(t)
	ctx := context.Background()
	k := newApprovers(t, a, priv, 1)
	path := filepath.Join(a.Cfg.Watch[0], "eicar.com")
	os.WriteFile(path, []byte(eicar), 0o640)
	ds, _ := a.scanner.ScanFile(path)
	order := func(approvers ...string) []byte {
		o := NewOrderDraft(Order{Agent: "lnx", Action: "quarantine", Path: path, SHA256: ds[0].SHA256, Alert: "A-1", Mandate: "m-1", Requester: "analyste1"}, time.Hour, time.Now())
		for _, ap := range approvers {
			o = k.approve(o, ap)
		}
		b, _ := json.Marshal(SignOrder(o, priv))
		return b
	}
	if _, err := a.Execute(ctx, order("chef")); err == nil {
		t.Fatal("one approver accepted")
	}
	if _, err := a.Execute(ctx, order("analyste1", "rssi")); err == nil {
		t.Fatal("requester counted as approver")
	}
	a.Journal = downJournal{}
	_, err := a.Execute(ctx, order("chef", "rssi"))
	a.Journal = &memJournal{}
	if err == nil {
		t.Fatal("executed without journal")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("file moved without journal")
	}
	good := order("chef", "rssi")
	msg, err := a.Execute(ctx, good)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("file still in place")
	}
	qid := strings.Fields(msg)[1]
	ro := NewOrderDraft(Order{Agent: "lnx", Action: "restore", Path: path, Quarantine: qid, Alert: "A-1", Mandate: "m-1", Requester: "analyste1"}, time.Hour, time.Now())
	ro = k.approve(k.approve(ro, "chef"), "rssi")
	rb, _ := json.Marshal(SignOrder(ro, priv))
	if _, err := a.Execute(ctx, rb); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != eicar {
		t.Fatal("not restored")
	}
	// The same order again (replay) is refused, even with the file back.
	if _, err := a.Execute(ctx, good); err == nil || !strings.Contains(err.Error(), "already executed") {
		t.Fatalf("replayed order: %v", err)
	}
	// An order whose file changed since the alert is refused.
	os.WriteFile(path, []byte(eicar+"x"), 0o640)
	if _, err := a.Execute(ctx, order("chef", "rssi")); err == nil {
		t.Fatal("changed file quarantined")
	}
	// Another agent's order is refused.
	o := NewOrderDraft(Order{Agent: "web", Action: "quarantine", Path: path, SHA256: ds[0].SHA256, Alert: "A-1", Mandate: "m-1", Requester: "x"}, time.Hour, time.Now())
	o = k.approve(k.approve(o, "chef"), "rssi")
	ob, _ := json.Marshal(SignOrder(o, priv))
	if _, err := a.Execute(ctx, ob); err == nil {
		t.Fatal("order for another agent executed")
	}
}

func TestIntegrity(t *testing.T) {
	a, _, sent, _ := newAgent(t)
	ctx := context.Background()
	etc := a.Cfg.FIM[0]
	os.MkdirAll(etc, 0o700)
	os.WriteFile(filepath.Join(etc, "crontab"), []byte("17 * * * * root run-parts\n"), 0o600)
	if _, err := a.Baseline(ctx); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(etc, "crontab"), []byte("17 * * * * root run-parts\n*/5 * * * * root /tmp/.x\n"), 0o600)
	os.WriteFile(filepath.Join(etc, "new"), []byte("x"), 0o600)
	ch, err := a.CheckIntegrity(ctx)
	if _, ferr := Flush(ctx, a.Outbox, a.Transport, 0); ferr != nil {
		t.Fatal(ferr)
	}
	if err != nil || len(ch) != 2 || ch[0].What != "modified" || ch[1].What != "added" {
		t.Fatalf("%v %+v", err, ch)
	}
	if all := strings.Join(*sent, "\n"); !strings.Contains(all, "fim.changed id=ga-") || !strings.Contains(all, " what=modified ") {
		t.Fatalf("%v", *sent)
	}
}

// lineTransport records the syslog lines it would send (no network).
type lineTransport struct {
	lines *[]string
	fail  error
}

func (lineTransport) Acknowledged() bool { return false }

func (t *lineTransport) Send(_ context.Context, recs []Record) ([]string, error) {
	if t.fail != nil {
		return nil, t.fail
	}
	var ids []string
	for _, r := range recs {
		*t.lines = append(*t.lines, Syslog{Host: "lnx"}.Line(r.Severity, r.Line, r.Queued))
		ids = append(ids, r.ID)
	}
	return ids, nil
}
