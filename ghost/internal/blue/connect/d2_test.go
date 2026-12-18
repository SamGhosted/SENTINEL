// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

func TestWindowsChannel(t *testing.T) {
	wl := `{"@timestamp":"2026-11-05T09:59:00Z","winlog":{"channel":"Security","event_id":4625,"computer_name":"DC-1.acme.example","event_data":{"TargetUserName":"x"}}}`
	if ev := decoded(t, adaptWindows, wl, Context{}); ev.Attrs["channel"] != "Security" {
		t.Fatalf("%+v", ev.Attrs)
	}
	nx := `{"EventTime":"2026-11-05 09:59:00","Hostname":"dc-1.acme.example","EventID":4625,"Channel":"Sec\u001burity"}`
	if ev := decoded(t, adaptWindows, nx, Context{}); ev.Attrs["channel"] != "" {
		t.Fatalf("hostile channel kept: %+v", ev.Attrs)
	}
}

func TestCloudAuditAdapter(t *testing.T) {
	ev := decoded(t, adaptCloudAudit, `{"id":"c1","time":"2026-11-05T09:59:00Z","tenant":"Sub-1.acme.example","actor":"ops@acme.example",`+
		`"action":"Microsoft.Authorization/roleAssignments/write","resource":"/subscriptions/s/rg/x","result":"Denied","src_ip":"203.0.113.5","service":"arm"}`, Context{})
	if ev.Kind != monitor.KindOther || ev.Action != "cloud.api.call" || ev.Outcome != monitor.OutcomeFailure || ev.Host != "sub-1.acme.example" ||
		ev.User != "ops@acme.example" || ev.SrcIP.String() != "203.0.113.5" || ev.SourceEventID != "cloud-c1" ||
		ev.Attrs["resource"] != "/subscriptions/s/rg/x" || ev.Process != "arm" {
		t.Fatalf("%+v", ev)
	}
	if ev := decoded(t, adaptCloudAudit, `{"tenant":"t.acme.example","action":"SignIn","result":"success"}`, Context{}); ev.Kind != monitor.KindAuth || ev.Action != "login" || ev.Outcome != monitor.OutcomeSuccess {
		t.Fatalf("%+v", ev)
	}
	// An address that does not parse is dropped, not passed on.
	if ev := decoded(t, adaptCloudAudit, `{"tenant":"t.acme.example","action":"x","src_ip":"999.1.1.1"}`, Context{}); ev.SrcIP.IsValid() {
		t.Fatal("bad address kept")
	}
	for _, bad := range []string{`{}`, `{"tenant":"t"}`, `[]`, `{"tenant":"t","action":"x","time":"yesterday"}`, `{"tenant":"t","action":1}`} {
		refused(t, adaptCloudAudit, bad)
	}
}

// hostile records for every format: control characters, escape sequences,
// bidirectional marks, oversized fields, invalid or extreme timestamps,
// invalid UTF-8, deep nesting, truncated input.
func hostileRecords() map[Format][]string {
	long := strings.Repeat("A", 100_000)
	ctl := `\u0000\u001b[2J\u202e\u0085`
	deep := strings.Repeat(`{"a":`, 5000) + `1` + strings.Repeat(`}`, 5000)
	return map[Format][]string{
		FormatSyslog: {
			"<38>1 2026-11-05T09:59:00Z " + long + " sshd - - - x",
			"<38>1 2026-11-05T09:59:00Z h.acme.example " + long + " - - - x",
			"<38>1 2026-11-05T09:59:00Z h.acme.example app - - - msg\x00\x1b[31m\u202eevil\n<0>injected",
			"<38>1 2026-11-05T09:59:00Z h.acme.example sshd - - - Failed password for " + long + " from 203.0.113.5 port 99999999999 ssh2",
			"<38>1 0000-00-00T00:00:00Z h a - - - x", "<38>1 9999-12-31T23:59:59Z h.acme.example a - - - x",
			"<38>1 2026-13-45T25:61:61Z h a - - - x", "<38>Feb 30 25:61:61 h a: x", "<14>1 - \xff\xfe app - - - \xc3\x28",
			"<", "<>", "<1", "<38>1", "<38>1 ", "<191>1 - - - - - - ", "\x00\x00\x00",
		},
		FormatWindows: {
			`{"@timestamp":"2026-11-05T09:59:00Z","winlog":{"event_id":4625,"computer_name":"` + long + `","event_data":{}}}`,
			`{"@timestamp":"2026-11-05T09:59:00Z","winlog":{"event_id":4625,"computer_name":"dc.acme.example","event_data":{"TargetUserName":"` + ctl + `","IpAddress":"` + long + `","IpPort":"-5"}}}`,
			`{"@timestamp":"2026-11-05T09:59:00Z","winlog":{"event_id":4688,"computer_name":"dc.acme.example","event_data":{"NewProcessName":"` + long + `"}}}`,
			`{"@timestamp":"0000-00-00","winlog":{"event_id":4625,"computer_name":"h"}}`, `{"winlog":{"event_id":"abc","computer_name":"h"}}`,
			`{"winlog":{"event_id":4625,"computer_name":"h","event_data":{"a":{"b":1}}}}`, deep, `{"winlog":`, `{"EventID":1e999,"Hostname":"h"}`,
		},
		FormatEDR: {
			`{"hostname":"h.acme.example","action":"` + ctl + `","user":"` + ctl + `"}`,
			`{"hostname":"h.acme.example","action":"x","process":"` + long + `","message":"` + long + `"}`,
			`{"hostname":"h.acme.example","action":"x","dst_port":99999999999999999999}`, `{"hostname":"h.acme.example","action":"x","timestamp":"0001-01-01T00:00:00Z"}`,
			`{"hostname":"h.acme.example","action":"x","src_ip":"` + ctl + `","domain":"` + long + `"}`, deep, `{"hostname":"h","action":"x"`, `null`, `"str"`, `[1,2]`,
		},
		FormatCloudAudit: {
			`{"tenant":"t.acme.example","action":"` + long + `","actor":"` + ctl + `","resource":"` + long + `"}`,
			`{"tenant":"` + ctl + `","action":"x"}`, `{"tenant":"t.acme.example","action":"x","id":"a b"}`, `{"tenant":"t.acme.example","action":"x","time":"2026-02-30T00:00:00Z"}`, deep, `null`,
		},
		FormatCloudTrail: {
			`{"eventName":"ConsoleLogin","recipientAccountId":"1","eventTime":"2026-11-05T09:59:00Z","userIdentity":{"userName":"` + ctl + `"},"requestParameters":{"userName":["x"]}}`,
			`{"eventName":"` + long + `","recipientAccountId":"1","eventTime":"2026-11-05T09:59:00Z"}`, deep, `{"eventName":"X","recipientAccountId":"1","eventTime":"2026-11-05T09:59:00Z","responseElements":"s"}`,
		},
	}
}

// Every hostile record is either refused as malformed or becomes an event
// whose fields respect the collector's bounds and carry no control, escape
// or direction-override character; nothing panics.
func TestHostileRecordsAreContained(t *testing.T) {
	bad := func(s string) bool {
		for _, r := range s {
			if r < 0x20 && r != '\n' && r != '\t' || r == 0x7f || (r >= 0x80 && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
				return true
			}
		}
		return !utf8.ValidString(s)
	}
	for f, recs := range hostileRecords() {
		a, _ := AdapterFor(f)
		for i, raw := range recs {
			out := Convert(a, []byte(raw), Context{Now: t0, Sender: "192.0.2.1"})
			if !json.Valid(out) || len(out) > MaxRecord+MaxRecord/4 && !strings.HasPrefix(string(out), `"`) {
				t.Fatalf("%s #%d: bad output (%d bytes)", f, i, len(out))
			}
			ev, err := monitor.Decode(out, t0, lim)
			if err != nil {
				if monitor.ReasonOf(err) == "" {
					t.Fatalf("%s #%d: refusal without reason: %v", f, i, err)
				}
				continue
			}
			vals := []string{ev.Host, ev.User, ev.Process, ev.Action, ev.Message, ev.SourceEventID}
			for k, v := range ev.Attrs {
				vals = append(vals, k, v)
				if len(v) > lim.MaxField {
					t.Fatalf("%s #%d: attr %s is %d bytes", f, i, k, len(v))
				}
			}
			for _, v := range vals {
				if bad(v) {
					t.Fatalf("%s #%d: unsafe text kept: %q", f, i, v)
				}
			}
			if len(ev.User) > lim.MaxField || len(ev.Process) > lim.MaxField || len(ev.Message) > lim.MaxMessage+8 {
				t.Fatalf("%s #%d: bounds exceeded", f, i)
			}
		}
	}
}

// The same record always gives the same bytes (attribute order included),
// whatever the number of repetitions.
func TestAdaptersDeterministic(t *testing.T) {
	samples := map[Format]string{
		FormatSyslog:     "<85>Nov  5 09:58:00 web-1.acme.example sudo:    bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id",
		FormatWindows:    `{"@timestamp":"2026-11-05T09:59:00Z","winlog":{"channel":"Security","event_id":4728,"computer_name":"DC","event_data":{"MemberName":"m","TargetGroupName":"G","SubjectUserName":"s"}}}`,
		FormatEDR:        `{"id":"1","timestamp":"2026-11-05T09:59:00Z","hostname":"h.acme.example","category":"file","action":"x","detection":"d","severity":"low","file":"f","sha256":"` + strings.Repeat("ab", 32) + `","domain":"a.example"}`,
		FormatCloudAudit: `{"id":"1","time":"2026-11-05T09:59:00Z","tenant":"t.acme.example","actor":"a","action":"x","resource":"r","result":"ok"}`,
	}
	for f, raw := range samples {
		a, _ := AdapterFor(f)
		first, ok := a([]byte(raw), Context{Now: t0})
		if !ok {
			t.Fatalf("%s refused its sample", f)
		}
		for i := 0; i < 50; i++ {
			if again, _ := a([]byte(raw), Context{Now: t0}); string(again) != string(first) {
				t.Fatalf("%s: output changed:\n%s\n%s", f, first, again)
			}
		}
	}
}

// ---- an event crosses the existing monitor ----

type rig struct {
	mu      sync.Mutex
	events  []monitor.Event
	journal []string
}

func (r *rig) Observe(e monitor.Event) { r.mu.Lock(); r.events = append(r.events, e); r.mu.Unlock() }

type mandates struct{}

func (mandates) Mandate(_ context.Context, id string) (model.Mandate, error) {
	if id != "m-1" {
		return model.Mandate{}, policy.ErrNotFound
	}
	return model.Mandate{ID: "m-1", OrgID: "org-1", AssetIDs: []string{"a-dc", "a-web", "a-cloud", "a-ws"}, MaxLevel: model.L1,
		NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(24 * time.Hour)}, nil
}

type assets struct{}

func (assets) Asset(_ context.Context, id string) (model.Asset, error) {
	m := map[string]string{"a-dc": "dc-1.acme.example", "a-web": "web-1.acme.example", "a-cloud": "123456789012", "a-ws": "ws-7.acme.example"}
	if h, ok := m[id]; ok {
		return model.Asset{ID: id, OrgID: "org-1", Kind: model.AssetHost, Identifier: h}, nil
	}
	return model.Asset{}, policy.ErrNotFound
}

type noKill struct{}

func (noKill) Engaged(context.Context, string) (bool, error) { return false, nil }

func TestConnectorsFeedTheMonitor(t *testing.T) {
	r := &rig{}
	col, err := monitor.NewCollector(monitor.Config{
		Clock: clk{}, Mandates: mandates{}, Assets: assets{}, Kill: noKill{},
		Journal: func(_ context.Context, kind, mandate, _ string, _ map[string]string) error {
			r.mu.Lock()
			r.journal = append(r.journal, kind+"/"+mandate)
			r.mu.Unlock()
			return nil
		},
		Sinks:   []monitor.Sink{r},
		Sources: []monitor.SourceSpec{{ID: "src-1", Org: "org-1", MandateID: "m-1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	inputs := []struct {
		f   Format
		raw string
	}{
		{FormatSyslog, "<38>1 2026-11-05T09:59:00Z web-1.acme.example sshd 1 - - Failed password for root from 203.0.113.5 port 22 ssh2"},
		{FormatWindows, `{"@timestamp":"2026-11-05T09:59:00Z","winlog":{"channel":"Security","event_id":4625,"computer_name":"DC-1.acme.example","event_data":{"TargetUserName":"adm"}}}`},
		{FormatEDR, `{"id":"e1","timestamp":"2026-11-05T09:59:00Z","hostname":"WS-7.acme.example","category":"process","action":"process.start","process":"x.exe"}`},
		{FormatCloudTrail, `{"eventTime":"2026-11-05T09:59:00Z","eventName":"ConsoleLogin","recipientAccountId":"123456789012","userIdentity":{"userName":"ops"}}`},
		{FormatSyslog, "garbage that no adapter reads"},
		{FormatSyslog, "<38>1 2026-11-05T09:59:00Z unknown-host.other.example sshd 1 - - x"}, // host outside the mandate
	}
	var batch [][]byte
	for _, in := range inputs {
		a, _ := AdapterFor(in.f)
		batch = append(batch, Convert(a, []byte(in.raw), Context{Now: t0}))
	}
	res, err := col.Ingest(context.Background(), "src-1", "test", batch)
	if err != nil {
		t.Fatal(err)
	}
	if res.Received != 6 || res.Accepted != 4 || res.Rejected[monitor.ReasonMalformed] != 1 {
		t.Fatalf("%+v", res)
	}
	if len(r.events) != 4 {
		t.Fatalf("%d events", len(r.events))
	}
	for _, e := range r.events {
		if e.Org != "org-1" || e.MandateID != "m-1" || e.AssetID == "" {
			t.Fatalf("event not attached to the declared source: %+v", e)
		}
	}
	if len(r.journal) == 0 {
		t.Fatal("nothing journaled")
	}
	// Same input, same ledger digest: deterministic end to end.
	col2, _ := monitor.NewCollector(monitor.Config{Clock: clk{}, Mandates: mandates{}, Assets: assets{}, Kill: noKill{},
		Journal: func(context.Context, string, string, string, map[string]string) error { return nil },
		Sources: []monitor.SourceSpec{{ID: "src-1", Org: "org-1", MandateID: "m-1"}}})
	res2, _ := col2.Ingest(context.Background(), "src-1", "test", batch)
	if res2.Digest != res.Digest {
		t.Fatalf("digest differs: %s %s", res.Digest, res2.Digest)
	}
}
