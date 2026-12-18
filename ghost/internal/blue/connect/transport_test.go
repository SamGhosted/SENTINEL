// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

type clk struct{}

func (clk) Now() time.Time { return t0 }

var loopback = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}

func nextWithin(t *testing.T, s monitor.Source, d time.Duration) [][]byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	b, err := s.Next(ctx)
	if err != nil {
		t.Fatalf("next: %v", err)
	}
	return b
}

func syslogLine(i int) string {
	return fmt.Sprintf("<38>1 2026-11-05T09:59:00Z web-1.acme.example sshd - - - Failed password for u%d from 203.0.113.5 port %d ssh2", i, 1000+i)
}

func TestUDPSyslogListener(t *testing.T) {
	l, err := Listen(ListenerConfig{Source: "s", Network: "udp", Addr: "127.0.0.1:0", Allow: loopback, Format: FormatSyslog, Clock: clk{}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("udp", l.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Two lines in one datagram, then an unreadable one.
	if _, err := c.Write([]byte(syslogLine(1) + "\n" + syslogLine(2) + "\r\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("garbage")); err != nil {
		t.Fatal(err)
	}
	var got [][]byte
	for len(got) < 3 {
		got = append(got, nextWithin(t, l, 5*time.Second)...)
	}
	e, err := monitor.Decode(got[1], t0, lim)
	if err != nil || e.User != "u2" {
		t.Fatalf("%+v %v", e, err)
	}
	if _, err := monitor.Decode(got[2], t0, lim); monitor.ReasonOf(err) != monitor.ReasonMalformed {
		t.Fatal("garbage not refused by the collector")
	}
	if st := l.Stats(); st.Received != 3 || st.Unread != 1 {
		t.Fatalf("%+v", st)
	}
}

func TestListenerRefusesUnknownSenders(t *testing.T) {
	only := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	l, err := Listen(ListenerConfig{Source: "s", Network: "udp", Addr: "127.0.0.1:0", Allow: only, Format: FormatSyslog, Clock: clk{}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, _ := net.Dial("udp", l.Addr())
	defer c.Close()
	_, _ = c.Write([]byte(syslogLine(1)))
	deadline := time.Now().Add(5 * time.Second)
	for l.Stats().RefusedSender == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if st := l.Stats(); st.RefusedSender != 1 || st.Received != 0 {
		t.Fatalf("%+v", st)
	}
	lt, err := Listen(ListenerConfig{Source: "s", Network: "tcp", Addr: "127.0.0.1:0", Allow: only, Format: FormatSyslog, Clock: clk{}})
	if err != nil {
		t.Fatal(err)
	}
	defer lt.Close()
	tc, err := net.Dial("tcp", lt.Addr())
	if err != nil {
		t.Fatal(err)
	}
	_ = tc.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := tc.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("connection from an unknown sender kept: %v", err)
	}
	_ = tc.Close()
}

func TestTCPSyslogFraming(t *testing.T) {
	l, err := Listen(ListenerConfig{Source: "s", Network: "tcp", Addr: "127.0.0.1:0", Allow: loopback, Format: FormatSyslog, Clock: clk{}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", l.Addr())
	if err != nil {
		t.Fatal(err)
	}
	framed := syslogLine(2)
	// The octet-counted frame is followed by a line too long, then a normal one.
	msg := syslogLine(1) + "\n" + fmt.Sprintf("%d %s", len(framed), framed) + "<14>1 - h app - - - " + strings.Repeat("y", MaxRecord+10) + "\n" + syslogLine(3) + "\n"
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	var got [][]byte
	for len(got) < 4 {
		got = append(got, nextWithin(t, l, 5*time.Second)...)
	}
	users := []string{}
	for _, g := range got {
		if e, err := monitor.Decode(g, t0, lim); err == nil {
			users = append(users, e.User)
		}
	}
	if fmt.Sprint(users) != "[u1 u2 u3]" || l.Stats().TooLong != 1 {
		t.Fatalf("%v %+v", users, l.Stats())
	}
	_ = c.Close()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestNetFlowListener(t *testing.T) {
	l, err := Listen(ListenerConfig{Source: "f", Network: "udp", Addr: "127.0.0.1:0", Allow: loopback, Format: FormatNetFlow5, Host: "router.acme.example", Clock: clk{}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, _ := net.Dial("udp", l.Addr())
	defer c.Close()
	_, _ = c.Write(nf5(nf5rec([4]byte{203, 0, 113, 5}, [4]byte{192, 0, 2, 10}, 1, 22, 2, 6)))
	got := nextWithin(t, l, 5*time.Second)
	if e, err := monitor.Decode(got[0], t0, lim); err != nil || e.Host != "router.acme.example" {
		t.Fatalf("%+v %v", e, err)
	}
	if _, err := Listen(ListenerConfig{Network: "tcp", Addr: "127.0.0.1:0", Allow: loopback, Format: FormatNetFlow5, Clock: clk{}}); err == nil {
		t.Fatal("netflow over tcp accepted")
	}
	if _, err := Listen(ListenerConfig{Network: "udp", Addr: "127.0.0.1:0", Format: FormatSyslog, Clock: clk{}}); err == nil {
		t.Fatal("listener without allowed senders accepted")
	}
}

func TestQueueDropsWhenFull(t *testing.T) {
	var c counters
	q := newQueue(2, &c)
	for i := 0; i < 5; i++ {
		q.put([]byte("x"))
	}
	if c.droppedFull.Load() != 3 {
		t.Fatal(c.droppedFull.Load())
	}
	b, _ := q.next(context.Background())
	if len(b) != 2 {
		t.Fatal(len(b))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := q.next(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func noSleep(context.Context, time.Duration) error { return nil }

func TestFileFollows(t *testing.T) {
	p := filepath.Join(t.TempDir(), "events.log")
	write := func(s string, flag int) {
		f, err := os.OpenFile(p, flag, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(s); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	}
	sleeps := atomic.Int32{}
	f, err := OpenFile(FileConfig{Source: "s", Path: p, Format: FormatSyslog, Clock: clk{},
		Sleep: func(ctx context.Context, d time.Duration) error {
			if sleeps.Add(1) > 3 {
				return context.Canceled
			}
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// Missing file: waits (then the test sleep gives up).
	if _, err := f.Next(context.Background()); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	sleeps.Store(0)
	write(syslogLine(1)+"\n"+syslogLine(2)+"\n\n"+syslogLine(3), os.O_CREATE|os.O_WRONLY)
	got := nextWithin(t, f, time.Second)
	if len(got) != 2 {
		t.Fatalf("%d (the incomplete last line must wait)", len(got))
	}
	write("\n", os.O_APPEND|os.O_WRONLY)
	if got := nextWithin(t, f, time.Second); len(got) != 1 {
		t.Fatal(len(got))
	}
	// Truncation: read again from the start.
	write(syslogLine(9)+"\n", os.O_TRUNC|os.O_WRONLY)
	got = nextWithin(t, f, time.Second)
	if e, _ := monitor.Decode(got[0], t0, lim); e.User != "u9" {
		t.Fatalf("%s", got[0])
	}
	// Rotation: a new file under the same name.
	_ = os.Rename(p, p+".1")
	write(syslogLine(7)+"\n", os.O_CREATE|os.O_WRONLY)
	got = nextWithin(t, f, time.Second)
	if e, _ := monitor.Decode(got[0], t0, lim); e.User != "u7" {
		t.Fatalf("%s", got[0])
	}
	// A line too long becomes one refused record.
	write(strings.Repeat("z", 70<<10)+"\n"+syslogLine(8)+"\n", os.O_APPEND|os.O_WRONLY)
	got = nextWithin(t, f, time.Second)
	if len(got) != 2 || f.Stats().TooLong != 1 {
		t.Fatalf("%d %+v", len(got), f.Stats())
	}
}

func TestFileOnceAndChecks(t *testing.T) {
	p := filepath.Join(t.TempDir(), "w.json")
	_ = os.WriteFile(p, []byte(`{"EventTime":"2026-11-05 09:59:00","Hostname":"h.acme.example","EventID":4625,"TargetUserName":"x"}`+"\nnot json\n"), 0o600)
	f, err := OpenFile(FileConfig{Source: "s", Path: p, Format: FormatWindows, Clock: clk{}, Once: true})
	if err != nil {
		t.Fatal(err)
	}
	got := nextWithin(t, f, time.Second)
	if len(got) != 2 || f.Stats().Unread != 1 {
		t.Fatalf("%d %+v", len(got), f.Stats())
	}
	if _, err := f.Next(context.Background()); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if _, err := OpenFile(FileConfig{Path: p, Format: "nope", Clock: clk{}}); err == nil {
		t.Fatal("unknown format")
	}
	link := filepath.Join(t.TempDir(), "link")
	_ = os.Symlink(p, link)
	fl, _ := OpenFile(FileConfig{Source: "s", Path: link, Format: FormatV1, Clock: clk{}, Once: true})
	if _, err := fl.Next(context.Background()); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("symbolic link followed: %v", err)
	}
}

func TestPoll(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch calls.Add(1) {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 2:
			if r.URL.Query().Get("cursor") != "" {
				t.Error("cursor on the first page")
			}
			var evs []string
			for i := 0; i < MaxBatch+5; i++ {
				evs = append(evs, fmt.Sprintf(`{"id":"%d","hostname":"h.acme.example","category":"auth","action":"login","outcome":"failure"}`, i))
			}
			fmt.Fprintf(w, `{"events":[%s,"junk"],"cursor":"c-1"}`, strings.Join(evs, ","))
		default:
			if r.URL.Query().Get("cursor") != "c-1" {
				t.Errorf("cursor %q", r.URL.Query().Get("cursor"))
			}
			fmt.Fprint(w, `{"events":[],"cursor":"c-1"}`)
		}
	}))
	defer srv.Close()
	stop := atomic.Int32{}
	p, err := NewPoll(PollConfig{Source: "edr", URL: srv.URL + "/api/events", Token: "s3cret", Clock: clk{},
		Sleep: func(ctx context.Context, d time.Duration) error {
			if stop.Add(1) > 5 {
				return context.Canceled
			}
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	first := nextWithin(t, p, 5*time.Second)
	second := nextWithin(t, p, 5*time.Second)
	if len(first) != MaxBatch || len(second) != 6 || p.Errors() != 1 || p.Stats().Unread != 1 {
		t.Fatalf("%d %d errors=%d %+v", len(first), len(second), p.Errors(), p.Stats())
	}
	if _, err := p.Next(context.Background()); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, u := range []string{"http://example.com/x", "ftp://127.0.0.1/", "https://user:pw@h/x", "::"} {
		if _, err := NewPoll(PollConfig{URL: u, Token: "t", Clock: clk{}}); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
	if _, err := NewPoll(PollConfig{URL: "https://edr.example/x", Clock: clk{}}); err == nil {
		t.Fatal("no token accepted")
	}
	bad, _ := NewPoll(PollConfig{URL: srv.URL, Token: "wrong", Clock: clk{}, Sleep: func(context.Context, time.Duration) error { return context.Canceled }})
	if _, err := bad.Next(context.Background()); err == nil || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("%v", err)
	}
}

func TestSimulated(t *testing.T) {
	for _, f := range []Format{FormatSyslog, FormatWindows, FormatCloudTrail, FormatZeek, FormatEDR} {
		host := "web-1.acme.example"
		if f == FormatCloudTrail {
			host = "123456789012"
		}
		s, err := NewSimulated(SimConfig{Source: "s", Format: f, Host: host, Clock: clk{}, PerBatch: 25, Total: 50, Sleep: noSleep})
		if err != nil {
			t.Fatal(err)
		}
		failures := 0
		for {
			b, err := s.Next(context.Background())
			if errors.Is(err, io.EOF) {
				break
			}
			for _, r := range b {
				e, err := monitor.Decode(r, t0, lim)
				if err != nil {
					t.Fatalf("%s: %s: %v", f, r, err)
				}
				if e.Outcome == monitor.OutcomeFailure {
					failures++
				}
			}
		}
		if failures != 20 || s.Stats().Received != 50 || s.Stats().Unread != 0 {
			t.Fatalf("%s: %d failures %+v", f, failures, s.Stats())
		}
	}
	if _, err := NewSimulated(SimConfig{Format: FormatV1, Host: "h", Clock: clk{}}); err == nil {
		t.Fatal("v1 simulation")
	}
}

// A file connector resumes where it stopped, only if the file is still the
// same one (fingerprint of its first bytes); otherwise it reads from the
// start: a duplicate rather than a loss.
func TestFileResume(t *testing.T) {
	p := filepath.Join(t.TempDir(), "events.jsonl")
	line := func(n int) string {
		return fmt.Sprintf(`{"time":"2026-11-05T10:00:00Z","kind":"auth","action":"login","host":"h%d"}`+"\n", n)
	}
	if err := os.WriteFile(p, []byte(line(1)+line(2)+line(3)), 0o600); err != nil {
		t.Fatal(err)
	}
	read := func(resume *FilePosition) ([][]byte, *File) {
		t.Helper()
		f, err := OpenFile(FileConfig{Source: "s", Path: p, Format: FormatV1, Clock: clk{}, Once: true, Resume: resume})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		var all [][]byte
		for {
			b, err := f.Next(context.Background())
			if errors.Is(err, io.EOF) {
				return all, f
			}
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, b...)
		}
	}
	got, f := read(nil)
	pos, ok := f.Position()
	if len(got) != 3 || !ok || pos.Offset != int64(3*len(line(1))) || pos.FPLen != int(pos.Offset) || f.Resumed() != 0 {
		t.Fatalf("%d %+v %v", len(got), pos, ok)
	}

	appendTo := func(s string) {
		h, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = h.WriteString(s)
		_ = h.Close()
	}
	appendTo(line(4) + line(5))
	got, f = read(&pos)
	if len(got) != 2 || !strings.Contains(string(got[0]), `"h4"`) || f.Resumed() != pos.Offset {
		t.Fatalf("resume: %q", got)
	}

	cases := map[string]func() FilePosition{
		"replaced by another file": func() FilePosition {
			_ = os.WriteFile(p, []byte(line(7)+line(8)+line(9)+line(9)+line(9)), 0o600)
			return pos
		},
		"truncated below the offset": func() FilePosition {
			_ = os.WriteFile(p, []byte(line(1)), 0o600)
			return pos
		},
		"inconsistent position": func() FilePosition {
			_ = os.WriteFile(p, []byte(line(1)+line(2)+line(3)+line(4)), 0o600)
			bad := pos
			bad.FPLen = 3
			return bad
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			resume := setup()
			_, f := read(&resume)
			if f.Resumed() != 0 {
				t.Fatalf("resumed at %d", f.Resumed())
			}
		})
	}

	// A position before the file is opened does not exist.
	f2, _ := OpenFile(FileConfig{Source: "s", Path: p, Format: FormatV1, Clock: clk{}})
	if _, ok := f2.Position(); ok {
		t.Fatal("position of an unopened file")
	}
	// A short file: the fingerprint covers what was read.
	_ = os.WriteFile(p, []byte(line(1)), 0o600)
	_, f = read(nil)
	short, _ := f.Position()
	appendTo(line(2))
	got, _ = read(&short)
	if short.FPLen != len(line(1)) || len(got) != 1 || !strings.Contains(string(got[0]), `"h2"`) {
		t.Fatalf("%+v %q", short, got)
	}
	// A long file: the fingerprint is bounded.
	_ = os.WriteFile(p, []byte(strings.Repeat(line(1), 30)), 0o600)
	_, f = read(nil)
	long, _ := f.Position()
	appendTo(line(2))
	got, _ = read(&long)
	if long.FPLen != fpMax || len(got) != 1 {
		t.Fatalf("%+v %d", long, len(got))
	}
}

// A queue is bounded in bytes too: a flood of large records is dropped and
// counted instead of held in memory; what is taken frees its room.
func TestQueueBoundedInBytes(t *testing.T) {
	var c counters
	q := newQueue(DefaultQueueLen, &c)
	big := make([]byte, MaxRecord)
	n := MaxQueueBytes / MaxRecord
	for i := 0; i < n+10; i++ {
		q.put(big)
	}
	if c.droppedFull.Load() != 10 || q.bytes.Load() != int64(n*MaxRecord) {
		t.Fatalf("dropped %d, %d bytes waiting", c.droppedFull.Load(), q.bytes.Load())
	}
	b, _ := q.next(context.Background())
	if q.bytes.Load() != int64((n-len(b))*MaxRecord) {
		t.Fatalf("taken %d, %d bytes waiting", len(b), q.bytes.Load())
	}
	q.put(big)
	if c.droppedFull.Load() != 10 {
		t.Fatal("room not freed")
	}
}

// What is kept of an unreadable record is bounded: the collector refuses
// it and keeps nothing.
func TestUnreadableBounded(t *testing.T) {
	junk := bytes.Repeat([]byte{0x01}, MaxRecord)
	out := Convert(func([]byte, Context) ([]byte, bool) { return nil, false }, junk, Context{})
	if len(out) > 6*maxUnreadable+2 {
		t.Fatalf("%d bytes kept of an unreadable record", len(out))
	}
	lim := monitor.Limits{}.WithDefaults()
	if _, err := monitor.Decode(out, time.Time{}, lim); monitor.ReasonOf(err) != monitor.ReasonMalformed {
		t.Fatal(err)
	}
}

// The poll follows no redirect: the token's API answers at its URL.
func TestPollNoRedirect(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		elsewhere.Add(1)
		fmt.Fprint(w, `{"events":[],"cursor":""}`)
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer srv.Close()
	p, err := NewPoll(PollConfig{Source: "edr", URL: srv.URL, Token: "s3cret", Clock: clk{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.poll(context.Background(), ""); !errors.Is(err, ErrPoll) || elsewhere.Load() != 0 {
		t.Fatalf("redirect followed: %v (%d)", err, elsewhere.Load())
	}
}

// A4: lines written to the old file just before a rotation (rename, then a
// new file) are read before the new file, none twice; the old file's last
// line without a newline is delivered too.
func TestFileRotationNoLoss(t *testing.T) {
	p := filepath.Join(t.TempDir(), "auth.log")
	app := func(path, s string) {
		h, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.WriteString(s); err != nil {
			t.Fatal(err)
		}
		_ = h.Close()
	}
	app(p, syslogLine(1)+"\n")
	f, err := OpenFile(FileConfig{Source: "s", Path: p, Format: FormatSyslog, Clock: clk{},
		Sleep: func(ctx context.Context, d time.Duration) error { return context.Canceled }})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	users := func() []string {
		var out []string
		for {
			got, err := f.Next(context.Background())
			if err != nil {
				return out
			}
			for _, r := range got {
				e, _ := monitor.Decode(r, t0, lim)
				out = append(out, e.User)
			}
		}
	}
	if u := users(); strings.Join(u, ",") != "u1" {
		t.Fatal(u)
	}
	// Written after the last read, then rotated before the next one.
	app(p, syslogLine(2)+"\n"+syslogLine(3))
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	app(p, syslogLine(4)+"\n")
	if u := users(); strings.Join(u, ",") != "u2,u3,u4" {
		t.Fatalf("got %v, want u2,u3,u4 (no loss, no duplicate)", u)
	}
	if f.Rotations() != 1 {
		t.Fatal(f.Rotations())
	}
	app(p, syslogLine(5)+"\n")
	if u := users(); strings.Join(u, ",") != "u5" {
		t.Fatal(u)
	}
}
