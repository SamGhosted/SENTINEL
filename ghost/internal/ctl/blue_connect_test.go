// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// startWithEnv starts a red+blue server whose environment is env.
func startWithEnv(t *testing.T, r *rig, env map[string]string) (*Server, error) {
	t.Helper()
	cfg := r.cfg()
	cfg.Getenv = func(k string) string { return env[k] }
	return NewServer(context.Background(), cfg)
}

// serve runs the server on a temporary socket; the returned function stops
// it and returns Serve's error.
func serve(t *testing.T, s *Server) func() error {
	t.Helper()
	ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "ghost.sock"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.ServeListener(ctx, ln) }()
	return func() error {
		cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			t.Fatal("server did not stop")
			return nil
		}
	}
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A simulated connector feeds the collector through the same path as
// "blue.ingest": events are journaled, stored and counted; its start and
// its stop are journaled; a ledger verification runs alongside it.
func TestBlueConnectorSimulated(t *testing.T) {
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	m := r.signed(1, []string{"a-dom", "a-net"}, r.clock.Now().Add(24*time.Hour))
	s, err := startWithEnv(t, r, map[string]string{"GHOST_BLUE_SIMULATE": "source=s-1,format=syslog,host=app.acme.example"})
	if err != nil {
		t.Fatal(err)
	}
	defer r.stop(s)
	if _, err := r.op(s, OpMandatePublish, "officer", m); err != nil {
		t.Fatal(err)
	}
	stop := serve(t, s)

	eventually(t, "simulated events stored", func() bool {
		st := r.status(s)
		return st.Store != nil && st.Store.Events >= 10 && len(st.Sources) == 1 && st.Sources[0].Accepted >= 10
	})
	st := r.status(s)
	if len(st.Connectors) != 1 || !st.Connectors[0].Running || st.Connectors[0].Source != "s-1" || st.Connectors[0].Stats.Received < 10 {
		t.Fatalf("%+v", st.Connectors)
	}
	if !r.ledgerHas(s, JournalConnectorStarted) || !r.ledgerHas(s, `"connector:s-1"`) {
		t.Fatal("connector start or ingestion not journaled")
	}
	for i := 0; i < 3; i++ { // exclusive lock against the connector's batches
		if _, err := r.op(s, OpVerify, "", nil); err != nil {
			t.Fatalf("verify while a connector runs: %v", err)
		}
	}

	if err := stop(); err != nil {
		t.Fatal(err)
	}
	st = r.status(s)
	if st.Connectors[0].Running || st.Connectors[0].Stopped != "instance stopping" {
		t.Fatalf("%+v", st.Connectors[0])
	}
	if !r.ledgerHas(s, JournalConnectorStopped) {
		t.Fatal("connector stop not journaled")
	}
	if _, err := r.op(s, OpVerify, "", nil); err != nil {
		t.Fatalf("ledger after the connector: %v", err)
	}
}

// A file connector reads what a forwarder writes; an unreadable line
// reaches the collector as malformed (counted), not as an error.
func TestBlueConnectorFile(t *testing.T) {
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	m := r.signed(1, []string{"a-dom", "a-net"}, r.clock.Now().Add(24*time.Hour))
	path := filepath.Join(t.TempDir(), "edr.jsonl")
	ts := r.clock.Now().Format(time.RFC3339)
	lines := `{"id":"1","timestamp":"` + ts + `","hostname":"app.acme.example","category":"authentication","action":"logon","outcome":"failure","user":"alice","src_ip":"203.0.113.9"}` + "\n" +
		"not json at all\n"
	if err := os.WriteFile(path, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := startWithEnv(t, r, map[string]string{"GHOST_BLUE_FILES": "source=s-1,format=edr,path=" + path})
	if err != nil {
		t.Fatal(err)
	}
	defer r.stop(s)
	if _, err := r.op(s, OpMandatePublish, "officer", m); err != nil {
		t.Fatal(err)
	}
	stop := serve(t, s)
	defer func() { _ = stop() }()

	eventually(t, "file events", func() bool {
		st := r.status(s)
		return len(st.Sources) == 1 && st.Sources[0].Received == 2
	})
	st := r.status(s)
	if st.Sources[0].Accepted != 1 || st.Sources[0].Rejected["malformed"] != 1 {
		t.Fatalf("%+v", st.Sources[0])
	}
	if c := st.Connectors[0]; c.Stats.Received != 2 || c.Stats.Unread != 1 || !strings.HasPrefix(c.Spec, "file s-1") {
		t.Fatalf("%+v", c)
	}
}

// Without an active mandate the batches are refused (journaled) and
// dropped; the connector keeps running.
func TestBlueConnectorWithoutMandate(t *testing.T) {
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	s, err := startWithEnv(t, r, map[string]string{"GHOST_BLUE_SIMULATE": "source=s-1,format=edr,host=app.acme.example"})
	if err != nil {
		t.Fatal(err)
	}
	defer r.stop(s)
	stop := serve(t, s)
	defer func() { _ = stop() }()
	eventually(t, "refused batch", func() bool { return r.ledgerHas(s, `"blue.ingest.refused"`) })
	st := r.status(s)
	if !st.Connectors[0].Running || st.Sources[0].Accepted != 0 || st.Sources[0].BatchesRefused == 0 {
		t.Fatalf("%+v %+v", st.Connectors[0], st.Sources[0])
	}
}

func TestBlueConnectorConfiguration(t *testing.T) {
	t.Run("undeclared source refuses the start", func(t *testing.T) {
		r := rigBlue(t, []string{"red", "blue"}, oneSource)
		_, err := startWithEnv(t, r, map[string]string{"GHOST_BLUE_SIMULATE": "source=s-9,format=syslog,host=h"})
		if err == nil || !strings.Contains(err.Error(), "s-9") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("malformed configuration refuses the start without the secret", func(t *testing.T) {
		r := rigBlue(t, []string{"red", "blue"}, oneSource)
		_, err := startWithEnv(t, r, map[string]string{
			"GHOST_BLUE_EDR_SOURCE": "s-1", "GHOST_BLUE_EDR_URL": "https://edr.example/api",
			"GHOST_BLUE_EDR_TOKEN": "s3cr3t-value", "GHOST_BLUE_EDR_POLL_SECONDS": "1",
		})
		if err == nil || strings.Contains(err.Error(), "s3cr3t-value") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("blue module off: ignored with a warning", func(t *testing.T) {
		r := rigBlue(t, []string{"red"}, nil)
		s, err := startWithEnv(t, r, map[string]string{"GHOST_BLUE_SIMULATE": "source=s-1,format=syslog,host=h"})
		if err != nil {
			t.Fatal(err)
		}
		defer r.stop(s)
		if len(s.connectors) != 0 || !strings.Contains(strings.Join(r.warns, "\n"), "connectors") {
			t.Fatalf("%v", r.warns)
		}
	})
	t.Run("a port already in use stops Serve", func(t *testing.T) {
		busy, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = busy.Close() }()
		r := rigBlue(t, []string{"red", "blue"}, oneSource)
		s, err := startWithEnv(t, r, map[string]string{
			"GHOST_BLUE_SYSLOG_SOURCE": "s-1", "GHOST_BLUE_SYSLOG_LISTEN": busy.LocalAddr().String(),
			"GHOST_BLUE_SYSLOG_ALLOW": "127.0.0.1",
		})
		if err != nil {
			t.Fatal(err)
		}
		defer r.stop(s)
		ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "ghost.sock"))
		if err != nil {
			t.Fatal(err)
		}
		if err := s.ServeListener(context.Background(), ln); err == nil || !strings.Contains(err.Error(), "s-1") {
			t.Fatalf("%v", err)
		}
		if r.ledgerHas(s, JournalConnectorStarted) {
			t.Fatal("a connector that did not bind was journaled as started")
		}
	})
}

// A syslog connector receives from allowed senders over UDP.
func TestBlueConnectorSyslogUDP(t *testing.T) {
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	m := r.signed(1, []string{"a-dom", "a-net"}, r.clock.Now().Add(24*time.Hour))
	probe, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.LocalAddr().String()
	_ = probe.Close()
	s, err := startWithEnv(t, r, map[string]string{
		"GHOST_BLUE_SYSLOG_SOURCE": "s-1", "GHOST_BLUE_SYSLOG_LISTEN": addr, "GHOST_BLUE_SYSLOG_ALLOW": "127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.stop(s)
	if _, err := r.op(s, OpMandatePublish, "officer", m); err != nil {
		t.Fatal(err)
	}
	stop := serve(t, s)
	defer func() { _ = stop() }()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	line := "<38>1 " + r.clock.Now().Format(time.RFC3339) + " app.acme.example sshd 42 - - Failed password for alice from 203.0.113.7 port 22 ssh2"
	eventually(t, "syslog event", func() bool {
		_, _ = conn.Write([]byte(line)) // UDP: resend until the listener is up
		st := r.status(s)
		return len(st.Sources) == 1 && st.Sources[0].Accepted >= 1
	})
}

func (r *rig) ledgerCount(needle string) int {
	r.t.Helper()
	n := 0
	_ = filepath.WalkDir(filepath.Join(r.data, "ledger"), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if b, rerr := os.ReadFile(p); rerr == nil {
				n += strings.Count(string(b), needle)
			}
		}
		return nil
	})
	return n
}

// Without a mandate, a sender sending one line at a time cannot make the
// connector journal one refusal per line: it waits after each refusal.
func TestBlueConnectorRefusalBackoff(t *testing.T) {
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	probe, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.LocalAddr().String()
	_ = probe.Close()
	s, err := startWithEnv(t, r, map[string]string{
		"GHOST_BLUE_SYSLOG_SOURCE": "s-1", "GHOST_BLUE_SYSLOG_LISTEN": addr, "GHOST_BLUE_SYSLOG_ALLOW": "127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.stop(s)
	stop := serve(t, s)
	defer func() { _ = stop() }()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	eventually(t, "first refusal", func() bool {
		_, _ = conn.Write([]byte("<13>Nov  4 12:00:00 h app: one line"))
		return r.ledgerHas(s, `"blue.ingest.refused"`)
	})
	for i := 0; i < 20; i++ {
		_, _ = conn.Write([]byte("<13>Nov  4 12:00:00 h app: one line"))
		time.Sleep(10 * time.Millisecond)
	}
	if n := r.ledgerCount(`"blue.ingest.refused"`); n > 2 {
		t.Fatalf("%d refusals journaled within %v", n, refusalBackoff)
	}
}

// After a restart, a file connector reads on from where it stopped (the
// collector's memory of event IDs is empty then: re-reading would store
// the same events twice). An unreadable saved position reads the file
// again from its start, with a warning.
func TestBlueConnectorFileResumesAfterRestart(t *testing.T) {
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	m := r.signed(1, []string{"a-dom", "a-net"}, r.clock.Now().Add(24*time.Hour))
	path := filepath.Join(t.TempDir(), "events.jsonl")
	n := 0
	add := func(k int) {
		h, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < k; i++ {
			n++
			_, _ = h.WriteString(`{"time":"` + r.clock.Now().Format(time.RFC3339) + `","kind":"auth","action":"login","outcome":"failure","host":"app.acme.example","attrs":{"n":"` + strconv.Itoa(n) + `"}}` + "\n")
		}
		_ = h.Close()
	}
	env := map[string]string{"GHOST_BLUE_FILES": "source=s-1,format=v1,path=" + path}
	run := func(want uint64) {
		t.Helper()
		s, err := startWithEnv(t, r, env)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.op(s, OpMandatePublish, "officer", m); err != nil && !strings.Contains(err.Error(), "already saved") {
			t.Fatal(err)
		}
		stop := serve(t, s)
		eventually(t, "file events", func() bool {
			st := r.status(s)
			return len(st.Sources) == 1 && st.Sources[0].Received >= want
		})
		time.Sleep(50 * time.Millisecond)
		if got := r.status(s).Sources[0].Received; got != want {
			t.Fatalf("received %d, want %d", got, want)
		}
		if err := stop(); err != nil {
			t.Fatal(err)
		}
		r.stop(s)
	}
	add(3)
	run(3)
	add(2)
	run(2) // only the new lines
	if r.ledgerCount(`"saved_offset"`) != 1 {
		t.Fatal("resume position not journaled at start")
	}

	if err := os.WriteFile(filepath.Join(r.data, ConnectorSubdir, "s-1.json"), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.warns = nil
	run(5) // from the start again
	if !strings.Contains(strings.Join(r.warns, "\n"), "read from its start") {
		t.Fatalf("%v", r.warns)
	}
}

// AUD-04: an online shop is watched from its web server's access log, with
// no change to the site; requests that look for a weakness raise an alert.
func TestBlueWebShopAccessLog(t *testing.T) {
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	m := r.signed(1, []string{"a-dom", "a-net"}, r.clock.Now().Add(24*time.Hour))
	path := filepath.Join(t.TempDir(), "access.log")
	ts := r.clock.Now().Format("02/Jan/2006:15:04:05 -0700")
	var b strings.Builder
	b.WriteString(`198.51.100.4 - - [` + ts + `] "GET /produits HTTP/1.1" 200 5120 "-" "Mozilla/5.0"` + "\n")
	for i, p := range []string{"/../../etc/passwd", "/item?id=1%27%20OR%20%271%27=%271", "/search?q=%3Cscript%3E", "/..%2f..%2fwp-config.php",
		"/cart?id=1%20UNION%20SELECT%20password%20FROM%20users", "/img/../../../etc/shadow"} {
		b.WriteString(`203.0.113.9 - - [` + ts + `] "GET ` + p + ` HTTP/1.1" ` + strconv.Itoa(400+i) + ` 0 "-" "curl/8"` + "\n")
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := startWithEnv(t, r, map[string]string{"GHOST_BLUE_FILES": "source=s-1,format=webaccess,host=app.acme.example,path=" + path})
	if err != nil {
		t.Fatal(err)
	}
	defer r.stop(s)
	if _, err := r.op(s, OpMandatePublish, "officer", m); err != nil {
		t.Fatal(err)
	}
	stop := serve(t, s)
	defer func() { _ = stop() }()
	eventually(t, "web events", func() bool {
		st := r.status(s)
		return len(st.Sources) == 1 && st.Sources[0].Accepted == 7
	})
	eventually(t, "web alert", func() bool {
		for _, a := range r.alerts(s, BlueAlertsRequest{}) {
			if a.Rule == "web.attack-requests.source" && a.Entity.Value == "203.0.113.9" {
				return true
			}
		}
		return false
	})
	for _, a := range r.alerts(s, BlueAlertsRequest{}) {
		if a.Entity.Value == "198.51.100.4" {
			t.Fatalf("an ordinary visitor raised an alert: %+v", a)
		}
	}
}
