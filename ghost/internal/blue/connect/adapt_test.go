// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"encoding/binary"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

var (
	t0  = time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)
	lim = monitor.Limits{}.WithDefaults()
)

// decoded runs an adapter and the collector's own decoder on its output:
// what a connector produces must be accepted by the collector.
func decoded(t *testing.T, a Adapter, raw string, c Context) monitor.Event {
	t.Helper()
	if c.Now.IsZero() {
		c.Now = t0
	}
	out, ok := a([]byte(raw), c)
	if !ok {
		t.Fatalf("adapter refused %q", raw)
	}
	ev, err := monitor.Decode(out, t0, lim)
	if err != nil {
		t.Fatalf("collector refused %s: %v", out, err)
	}
	return ev
}

func refused(t *testing.T, a Adapter, raw string) {
	t.Helper()
	if _, ok := a([]byte(raw), Context{Now: t0}); ok {
		t.Fatalf("adapter accepted %q", raw)
	}
	if _, err := monitor.Decode(Convert(a, []byte(raw), Context{Now: t0}), t0, lim); monitor.ReasonOf(err) != monitor.ReasonMalformed {
		t.Fatalf("unreadable record not refused as malformed: %v", err)
	}
}

func TestSyslogAdapter(t *testing.T) {
	cases := []struct {
		raw                         string
		kind, action, outcome, user string
		src                         string
	}{
		{"<38>1 2026-11-05T09:59:00Z web-1.acme.example sshd 812 - - Failed password for invalid user admin from 203.0.113.5 port 51515 ssh2",
			"auth", "login", "failure", "admin", "203.0.113.5"},
		{"<38>1 2026-11-05T09:59:00.5+01:00 web-1.acme.example sshd 812 - [meta x=\"1\"] Accepted publickey for alice from 198.51.100.7 port 40000 ssh2",
			"auth", "login", "success", "alice", "198.51.100.7"},
		{"<38>Nov  5 09:58:00 web-1.acme.example sshd[812]: Invalid user oracle from 203.0.113.9 port 1",
			"auth", "login", "failure", "oracle", "203.0.113.9"},
		{"<85>Nov  5 09:58:00 web-1.acme.example sudo:    bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/id",
			"auth", "privilege.use", "success", "bob", ""},
		{"<85>Nov  5 09:58:00 web-1.acme.example sudo: pam_unix(sudo:auth): authentication failure; logname=x uid=1000 euid=0 tty=/dev/pts/0 ruser=x rhost=  user=carol",
			"auth", "privilege.use", "failure", "carol", ""},
		{"<14>1 - web-1.acme.example cron - - - job done", "system", "syslog.message", "unknown", "", ""},
	}
	for _, c := range cases {
		ev := decoded(t, adaptSyslog, c.raw, Context{})
		if string(ev.Kind) != c.kind || ev.Action != c.action || string(ev.Outcome) != c.outcome || ev.User != c.user ||
			ev.Host != "web-1.acme.example" || (c.src != "" && ev.SrcIP.String() != c.src) {
			t.Errorf("%q -> %+v", c.raw, ev)
		}
	}
	ev := decoded(t, adaptSyslog, "<85>Nov  5 09:58:00 web-1.acme.example sudo:    bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id", Context{})
	if ev.Attrs["target_user"] != "root" || ev.Attrs["command"] != "/usr/bin/id" || ev.Process != "sudo" {
		t.Fatalf("%+v", ev)
	}
	// RFC 3164 without year: a December line read in January is last year.
	jan := Context{Now: time.Date(2027, 1, 1, 0, 1, 0, 0, time.UTC)}
	out, _ := adaptSyslog([]byte("<14>Dec 31 23:59:00 h.acme.example app: x"), jan)
	if !strings.Contains(string(out), `"2026-12-31T23:59:00Z"`) {
		t.Fatalf("%s", out)
	}
	// The sender's address stands for a missing host name.
	if ev := decoded(t, adaptSyslog, "<14>1 2026-11-05T09:59:00Z - app - - - x", Context{Sender: "192.0.2.7"}); ev.Host != "192.0.2.7" {
		t.Fatal(ev.Host)
	}
	for _, bad := range []string{"", "plain text", "<999>1 - h a - - - x", "<14>1 not-a-time h a - - - x", "<14>Foo 99 12:00:00 h a: x"} {
		refused(t, adaptSyslog, bad)
	}
}

func TestSyslogHostileFields(t *testing.T) {
	// Escape sequences in a user name: the field is dropped, the line kept.
	ev := decoded(t, adaptSyslog, "<38>1 2026-11-05T09:59:00Z web-1.acme.example sshd - - - Failed password for \x1b[31mroot from 203.0.113.5 port 1 ssh2", Context{})
	if ev.User != "" || ev.Outcome != monitor.OutcomeFailure {
		t.Fatalf("%+v", ev)
	}
	// Bidirectional controls in free text are neutralized by the collector.
	ev = decoded(t, adaptSyslog, "<14>1 2026-11-05T09:59:00Z web-1.acme.example app - - - abc\u202edef", Context{})
	if strings.ContainsRune(ev.Message, 0x202e) {
		t.Fatal("bidi kept")
	}
	// A huge line is cut to the record bound before adapting.
	huge := "<14>1 2026-11-05T09:59:00Z web-1.acme.example app - - - " + strings.Repeat("x", 3*MaxRecord)
	if out := Convert(adaptSyslog, []byte(huge), Context{Now: t0}); len(out) > MaxRecord+1024 {
		t.Fatalf("%d bytes", len(out))
	}
}

func TestWindowsAdapter(t *testing.T) {
	wlb := func(id int, data string) string {
		return `{"@timestamp":"2026-11-05T09:59:00.123Z","winlog":{"event_id":` + itoa(id) + `,"computer_name":"DC-1.acme.example","event_data":{` + data + `}}}`
	}
	ev := decoded(t, adaptWindows, wlb(4625, `"TargetUserName":"Administrator","IpAddress":"203.0.113.5","IpPort":"50000"`), Context{})
	if ev.Kind != monitor.KindAuth || ev.Outcome != monitor.OutcomeFailure || ev.User != "Administrator" || ev.SrcIP.String() != "203.0.113.5" ||
		ev.SrcPort != 50000 || ev.Host != "dc-1.acme.example" || ev.Attrs["event_id"] != "4625" {
		t.Fatalf("%+v", ev)
	}
	if ev := decoded(t, adaptWindows, wlb(4624, `"TargetUserName":"bob","IpAddress":"-"`), Context{}); ev.Outcome != monitor.OutcomeSuccess || ev.SrcIP.IsValid() {
		t.Fatalf("%+v", ev)
	}
	nx := `{"EventTime":"2026-11-05 09:59:00","Hostname":"dc-1.acme.example","EventID":4728,"MemberName":"CN=eve","TargetGroupName":"Domain Admins","SubjectUserName":"admin"}`
	if ev := decoded(t, adaptWindows, nx, Context{}); ev.Action != "group.member.add" || ev.Attrs["group"] != "domain admins" || ev.Attrs["by"] != "admin" {
		t.Fatalf("%+v", ev)
	}
	for id, action := range map[int]string{1102: "audit.log.cleared", 4720: "account.create", 4688: "process.start", 7045: "service.install", 4740: "account.lockout", 4799: "windows.event"} {
		if ev := decoded(t, adaptWindows, wlb(id, `"SubjectUserName":"x","NewProcessName":"C:\\w\\a.exe","ServiceName":"svc"`), Context{}); ev.Action != action {
			t.Errorf("%d -> %s", id, ev.Action)
		}
	}
	if ev := decoded(t, adaptWindows, wlb(4719, `"AuditPolicyChanges":"Success removed"`), Context{}); ev.Action != "audit.policy.disabled" {
		t.Fatal(ev.Action)
	}
	for _, bad := range []string{`{}`, `{"winlog":{"event_id":4625}}`, `not json`, wlb(4625, `"x":1`)} {
		refused(t, adaptWindows, bad)
	}
}

func TestCloudTrailAdapter(t *testing.T) {
	rec := func(name, extra string) string {
		return `{"eventTime":"2026-11-05T09:59:00Z","eventName":"` + name + `","eventSource":"iam.amazonaws.com","sourceIPAddress":"203.0.113.5",` +
			`"recipientAccountId":"123456789012","eventID":"e-1","userIdentity":{"type":"IAMUser","userName":"ops"}` + extra + `}`
	}
	ev := decoded(t, adaptCloudTrail, rec("ConsoleLogin", `,"responseElements":{"ConsoleLogin":"Failure"}`), Context{})
	if ev.Kind != monitor.KindAuth || ev.Outcome != monitor.OutcomeFailure || ev.Host != "123456789012" || ev.User != "ops" || ev.SourceEventID != "e-1" {
		t.Fatalf("%+v", ev)
	}
	if ev := decoded(t, adaptCloudTrail, rec("StopLogging", ""), Context{}); ev.Action != "audit.policy.disabled" || ev.Kind != monitor.KindConfig {
		t.Fatalf("%+v", ev)
	}
	if ev := decoded(t, adaptCloudTrail, rec("DeleteTrail", ""), Context{}); ev.Action != "audit.log.cleared" {
		t.Fatal(ev.Action)
	}
	admin := rec("AttachUserPolicy", `,"requestParameters":{"userName":"x","policyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}`)
	if ev := decoded(t, adaptCloudTrail, admin, Context{}); ev.Action != "group.member.add" || ev.Attrs["group"] != "administrators" {
		t.Fatalf("%+v", ev)
	}
	if ev := decoded(t, adaptCloudTrail, rec("DescribeInstances", `,"errorCode":"AccessDenied"`), Context{}); ev.Action != "cloud.api.call" ||
		ev.Outcome != monitor.OutcomeFailure || ev.Attrs["error"] != "accessdenied" {
		t.Fatalf("%+v", ev)
	}
	for _, bad := range []string{`{}`, `{"eventName":"X","recipientAccountId":"1","eventTime":"bad"}`} {
		refused(t, adaptCloudTrail, bad)
	}
}

func TestZeekAdapter(t *testing.T) {
	raw := `{"ts":1793872740.25,"uid":"C1","id.orig_h":"203.0.113.5","id.orig_p":51515,"id.resp_h":"192.0.2.10","id.resp_p":22,"proto":"tcp","service":"ssh","conn_state":"REJ","orig_bytes":1200,"resp_bytes":0}`
	ev := decoded(t, adaptZeek, raw, Context{Host: "sensor-1.acme.example"})
	if ev.Kind != monitor.KindNetwork || ev.Outcome != monitor.OutcomeFailure || ev.DstPort != 22 || ev.Host != "sensor-1.acme.example" ||
		ev.SourceEventID != "zeek-C1" || ev.Attrs["service"] != "ssh" || ev.Attrs["bytes"] != "1200" || ev.Attrs["bytes_back"] != "" {
		t.Fatalf("%+v", ev)
	}
	if _, ok := adaptZeek([]byte(raw), Context{Now: t0}); ok {
		t.Fatal("flow without a configured host accepted")
	}
	refused(t, adaptZeek, `{"ts":-1,"id.orig_h":"a","id.resp_h":"b"}`)
}

func nf5(records ...[]byte) []byte {
	h := make([]byte, nf5Header)
	binary.BigEndian.PutUint16(h[0:2], 5)
	binary.BigEndian.PutUint16(h[2:4], uint16(len(records)))
	binary.BigEndian.PutUint32(h[4:8], 100_000)            // uptime ms
	binary.BigEndian.PutUint32(h[8:12], uint32(t0.Unix())) // export secs
	for _, r := range records {
		h = append(h, r...)
	}
	return h
}

func nf5rec(src, dst [4]byte, sp, dp uint16, flags, proto byte) []byte {
	r := make([]byte, nf5Record)
	copy(r[0:4], src[:])
	copy(r[4:8], dst[:])
	binary.BigEndian.PutUint32(r[24:28], 99_000) // first: 1 s before export
	binary.BigEndian.PutUint16(r[32:34], sp)
	binary.BigEndian.PutUint16(r[34:36], dp)
	r[37], r[38] = flags, proto
	return r
}

func TestNetFlow5Adapter(t *testing.T) {
	d := nf5(nf5rec([4]byte{203, 0, 113, 5}, [4]byte{192, 0, 2, 10}, 51515, 22, 0x02, 6),
		nf5rec([4]byte{198, 51, 100, 7}, [4]byte{192, 0, 2, 10}, 40000, 443, 0x12, 6))
	out := AdaptNetFlow5(d, Context{Now: t0, Sender: "192.0.2.1"})
	if len(out) != 2 {
		t.Fatalf("%d", len(out))
	}
	e0, err := monitor.Decode(out[0], t0, lim)
	if err != nil || e0.Outcome != monitor.OutcomeFailure || e0.Host != "192.0.2.1" || !e0.Time.Equal(t0.Add(-time.Second)) || e0.DstPort != 22 {
		t.Fatalf("%+v %v", e0, err)
	}
	if e1, _ := monitor.Decode(out[1], t0, lim); e1.Outcome != monitor.OutcomeSuccess {
		t.Fatalf("%+v", e1)
	}
	for _, bad := range [][]byte{nil, d[:30], append(append([]byte{}, d...), 0), nf5()} {
		got := AdaptNetFlow5(bad, Context{Now: t0, Sender: "192.0.2.1"})
		if _, err := monitor.Decode(got[0], t0, lim); len(got) != 1 || monitor.ReasonOf(err) != monitor.ReasonMalformed {
			t.Fatalf("malformed datagram not refused: %v", err)
		}
	}
}

func TestEDRAdapter(t *testing.T) {
	ev := decoded(t, adaptEDR, `{"id":"a1","timestamp":"2026-11-05T09:59:00Z","hostname":"WS-7.acme.example","category":"process","action":"Process Start",`+
		`"outcome":"success","user":"bob","process":"C:\\tmp\\x.exe","detection":"Suspicious child process","severity":"High"}`, Context{})
	if ev.Kind != monitor.KindProcess || ev.Action != "process-start" || ev.Host != "ws-7.acme.example" || ev.Attrs["edr_detection"] != "Suspicious child process" ||
		ev.Attrs["edr_severity"] != "high" || ev.SourceEventID != "edr-a1" {
		t.Fatalf("%+v", ev)
	}
	if ev := decoded(t, adaptEDR, `{"hostname":"h.acme.example","category":"weird","action":"x"}`, Context{}); ev.Kind != monitor.KindOther || ev.Outcome != monitor.OutcomeUnknown {
		t.Fatalf("%+v", ev)
	}
	sum := strings.Repeat("AB", 32)
	ev = decoded(t, adaptEDR, `{"hostname":"h.acme.example","category":"network","action":"dns.query","domain":"Bad.Example.","sha256":"`+sum+`"}`, Context{Now: t0})
	if ev.Attrs["domain"] != "bad.example" || ev.Attrs["sha256"] != strings.ToLower(sum) {
		t.Fatalf("%+v", ev.Attrs)
	}
	ev = decoded(t, adaptEDR, `{"hostname":"h.acme.example","action":"x","domain":"a b","sha256":"xyz"}`, Context{Now: t0})
	if _, ok := ev.Attrs["domain"]; ok || ev.Attrs["sha256"] != "" {
		t.Fatalf("invalid domain or digest kept: %+v", ev.Attrs)
	}
	refused(t, adaptEDR, `{"hostname":"h"}`)
	refused(t, adaptEDR, `{"hostname":"h","action":"x","timestamp":"yesterday"}`)
}

func TestHelpers(t *testing.T) {
	if token("AttachUserPolicy!!") != "attachuserpolicy" || token("") != "unknown" || len(token(strings.Repeat("a", 100))) != 48 {
		t.Fatal("token")
	}
	if field("a\nb") != "" || field("\u202eabc") != "" || len(field(strings.Repeat("é", 200))) > 256 {
		t.Fatal("field")
	}
	if _, ok := AdapterFor("nope"); ok || len(Formats()) != 18 {
		t.Fatal("formats")
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// TestSyslogGhostAgent: the GHOST agent's alerts (E8) become file events.
func TestSyslogGhostAgent(t *testing.T) {
	ev := decoded(t, adaptSyslog, `<130>1 2026-11-05T09:59:00Z lnx ghost-av - - - malware.detected rule=EICAR_Test_File kind=rule path="/tmp/a b/eicar.com" sha256=275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f size=68`, Context{})
	if ev.Kind != "file" || ev.Action != "malware.detected" || ev.Attrs["path"] != "/tmp/a b/eicar.com" || ev.Attrs["rule"] != "EICAR_Test_File" || ev.Host != "lnx" {
		t.Fatalf("%+v", ev)
	}
	ev = decoded(t, adaptSyslog, `<132>1 2026-11-05T09:59:00Z lnx ghost-av - - - fim.changed what=modified path=/etc/crontab`, Context{})
	if ev.Action != "fim.changed" || ev.Attrs["what"] != "modified" {
		t.Fatalf("%+v", ev)
	}
}
