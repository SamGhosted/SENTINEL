// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package discovery

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
)

// TestNoDirectNetwork is the guard: the sources of the engine must not be
// able to reach the network by themselves. Only the egress session's
// DialContext (the dialer interface) may open a connection.
func TestNoDirectNetwork(t *testing.T) {
	forbiddenImports := map[string]bool{"net/http": true, "os/exec": true, "unsafe": true, "net/rpc": true, "net/smtp": true, "net/textproto": true}
	forbiddenSel := map[string]bool{
		"net.Dial": true, "net.DialTimeout": true, "net.DialTCP": true, "net.DialUDP": true, "net.DialIP": true, "net.DialUnix": true,
		"net.Listen": true, "net.ListenTCP": true, "net.ListenUDP": true, "net.ListenPacket": true, "net.ListenConfig": true,
		"net.Dialer": true, "net.Resolver": true, "net.DefaultResolver": true,
		"net.LookupHost": true, "net.LookupIP": true, "net.LookupAddr": true, "net.LookupCNAME": true, "net.LookupMX": true,
		"net.LookupNS": true, "net.LookupPort": true, "net.LookupSRV": true, "net.LookupTXT": true, "net.ResolveTCPAddr": true,
		"net.ResolveUDPAddr": true, "net.ResolveIPAddr": true,
		"tls.Dial": true, "tls.DialWithDialer": true, "tls.Listen": true,
		"syscall.Socket": true, "syscall.Connect": true, "syscall.Bind": true,
	}
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal("no sources", err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range file.Imports {
			if p := strings.Trim(imp.Path.Value, `"`); forbiddenImports[p] {
				t.Errorf("%s imports %s", f, p)
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && forbiddenSel[id.Name+"."+sel.Sel.Name] {
					t.Errorf("%s uses %s.%s", f, id.Name, sel.Sel.Name)
				}
			}
			return true
		})
	}
}

func TestExpand(t *testing.T) {
	got, err := expand([]string{"192.0.2.0/30", "192.0.2.2", "10.0.0.9"}, 16)
	if err != nil {
		t.Fatal(err)
	}
	// A /30 is a slice: every address kept, sorted, de-duplicated.
	want := []string{"10.0.0.9", "192.0.2.0", "192.0.2.1", "192.0.2.2", "192.0.2.3"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Fatalf("%v", got)
		}
	}
	if g, err := expand([]string{"192.0.2.7/32", "192.0.2.8/31"}, 16); err != nil || len(g) != 3 {
		t.Fatalf("/32 and /31 keep every address: %v %v", g, err)
	}
	for _, bad := range [][]string{{"192.0.2.0/24"}, {"2001:db8::/64"}, {"not-an-ip"}, {}, {"fe80::1%eth0"}} {
		if _, err := expand(bad, 16); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if _, err := expand([]string{"192.0.2.0/24"}, 256); err != nil {
		t.Errorf("a /24 fits the default cap: %v", err)
	}
}

func TestIdentify(t *testing.T) {
	for _, c := range []struct {
		banner, svc, conf string
		port              int
	}{
		{"SSH-2.0-OpenSSH_9.6", "ssh", ConfConfirmed, 2222},
		{"220 mail.example ESMTP Postfix", "smtp", ConfConfirmed, 25},
		{"220 ProFTPD ready (FTP)", "ftp", ConfConfirmed, 21},
		{"220 hello", "smtp", ConfProbable, 25},
		{"220 hello", "unidentified", ConfTheoretical, 9999},
		{"+OK Dovecot ready.", "pop3", ConfConfirmed, 110},
		{"* OK IMAP4rev1", "imap", ConfConfirmed, 143},
		{"???", "ssh", ConfProbable, 22},
		{"???", "unidentified", ConfTheoretical, 31337},
	} {
		if s, conf := identify(c.banner, c.port); s != c.svc || conf != c.conf {
			t.Errorf("%q:%d -> %s/%s, want %s/%s", c.banner, c.port, s, conf, c.svc, c.conf)
		}
	}
	if got := cleanBanner([]byte("SSH-2.0-x\x00\x01y\r\nsecond line")); got != "SSH-2.0-x..y" {
		t.Errorf("clean banner %q", got)
	}
	if got := cleanBanner([]byte(strings.Repeat("a", 250))); len(got) != maxBannerChars {
		t.Errorf("banner not bounded: %d", len(got))
	}
}

// fakeDialer scripts the egress session: it records every destination and
// never touches the network.
type fakeDialer struct {
	calls []string
	fn    func(addr string) (net.Conn, error)
}

func (f *fakeDialer) DialContext(_ context.Context, _, addr string) (net.Conn, error) {
	f.calls = append(f.calls, addr)
	return f.fn(addr)
}

func newProber(d dialer, budget int) *prober {
	return &prober{d: d, pace: func(ctx context.Context) error { return ctx.Err() }, connectTimeout: time.Second,
		bannerWait: 20 * time.Millisecond, budget: budget, tlsFirst: tlsPorts}
}

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func TestSilentHostIsLeftAlone(t *testing.T) {
	d := &fakeDialer{fn: func(string) (net.Conn, error) { return nil, os.ErrDeadlineExceeded }}
	p := newProber(d, 100)
	ports := []int{21, 22, 25, 80, 110, 143, 993, 995, 1433, 1521, 2049, 3306, 5432, 5900, 6379}
	hosts, st, err := p.sweep(context.Background(), addrs("192.0.2.1"), ports)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.calls) != silentLimit || st.SkippedSilent != len(ports)-silentLimit || st.NoResponse != silentLimit || len(hosts) != 0 {
		t.Fatalf("calls %v stats %+v hosts %v", d.calls, st, hosts)
	}
}

func TestRefusedPortMeansHostUp(t *testing.T) {
	d := &fakeDialer{fn: func(string) (net.Conn, error) { return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED} }}
	hosts, st, err := newProber(d, 10).sweep(context.Background(), addrs("192.0.2.1"), []int{22, 80})
	if err != nil || len(hosts) != 1 || hosts[0].ClosedPorts != 2 || st.Closed != 2 || st.HostsUp != 1 {
		t.Fatalf("%v %+v %v", hosts, st, err)
	}
}

func TestFailClosed(t *testing.T) {
	deny := &fakeDialer{fn: func(string) (net.Conn, error) { return nil, fmt.Errorf("%w: not in token", egress.ErrDenied) }}
	if _, _, err := newProber(deny, 10).sweep(context.Background(), addrs("192.0.2.1", "192.0.2.2"), []int{22}); !errors.Is(err, errFatal) || len(deny.calls) != 1 {
		t.Fatalf("a refusal must stop the execution at once: %v after %d call(s)", err, len(deny.calls))
	}
	expired := &fakeDialer{fn: func(string) (net.Conn, error) { return nil, egress.ErrTokenInvalid }}
	if _, _, err := newProber(expired, 10).sweep(context.Background(), addrs("192.0.2.1"), []int{22}); !errors.Is(err, errFatal) {
		t.Fatalf("invalid token: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	idle := &fakeDialer{fn: func(string) (net.Conn, error) { return nil, os.ErrDeadlineExceeded }}
	if _, _, err := newProber(idle, 10).sweep(ctx, addrs("192.0.2.1"), []int{22}); !errors.Is(err, errFatal) || len(idle.calls) != 0 {
		t.Fatalf("a cancelled context must stop before any connection: %v, %d call(s)", err, len(idle.calls))
	}
	if _, _, err := newProber(idle, 1).sweep(context.Background(), addrs("192.0.2.1"), []int{22, 80}); !errors.Is(err, errFatal) {
		t.Fatalf("exhausted budget: %v", err)
	}
}

func TestPacerSpacesAttempts(t *testing.T) {
	pace := pacer(50) // 20 ms, a little more in practice
	start := time.Now()
	for i := 0; i < 4; i++ {
		if err := pace(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d < 55*time.Millisecond {
		t.Fatalf("4 attempts in %v: bursts are not allowed", d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	pace = pacer(1)
	_ = pace(ctx)
	cancel()
	if err := pace(ctx); err == nil {
		t.Fatal("a cancelled context must interrupt the wait")
	}
}

func TestTLSPortSet(t *testing.T) {
	if _, err := tlsPortSet("9999", []int{22}); err == nil {
		t.Fatal("tls_ports outside the request accepted")
	}
	if _, err := tlsPortSet("x", []int{22}); err == nil {
		t.Fatal("garbage accepted")
	}
	s, err := tlsPortSet("8883", []int{8883})
	if err != nil || !s[8883] || !s[443] {
		t.Fatalf("%v %v", s, err)
	}
}

// TestAnsweringHostIsNotLeftAlone: a host that answered keeps being probed
// past a run of silent ports (lab correction C30, Metasploitable 2).
func TestAnsweringHostIsNotLeftAlone(t *testing.T) {
	d := &fakeDialer{fn: func(addr string) (net.Conn, error) {
		switch {
		case strings.HasSuffix(addr, ":139"):
			return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
		case strings.HasSuffix(addr, ":1524"):
			c1, c2 := net.Pipe()
			go func() { _, _ = c2.Write([]byte("root@metasploitable:/# ")); _ = c2.Close() }()
			return c1, nil
		}
		return nil, os.ErrDeadlineExceeded
	}}
	ports := []int{139, 143, 389, 443, 445, 512, 1524}
	hosts, st, err := newProber(d, 100).sweep(context.Background(), addrs("192.0.2.1"), ports)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.calls) != len(ports) || st.SkippedSilent != 0 || len(hosts) != 1 || len(hosts[0].Services) != 1 || hosts[0].Services[0].Port != 1524 {
		t.Fatalf("calls %d stats %+v hosts %+v", len(d.calls), st, hosts)
	}
}

// TestFirewalledHostWebPortsTriedFirst: a host that drops closed ports is
// still found by its web ports (lab correction C31, machine web).
func TestFirewalledHostWebPortsTriedFirst(t *testing.T) {
	d := &fakeDialer{fn: func(addr string) (net.Conn, error) {
		if strings.HasSuffix(addr, ":443") {
			c1, c2 := net.Pipe()
			go func() { _ = c2.Close() }()
			return c1, nil
		}
		return nil, os.ErrDeadlineExceeded
	}}
	hosts, _, err := newProber(d, 100).sweep(context.Background(), addrs("192.0.2.1"), []int{21, 22, 23, 25, 53, 80, 110, 443})
	if err != nil || len(hosts) != 1 || len(hosts[0].Services) != 1 || hosts[0].Services[0].Port != 443 {
		t.Fatalf("hosts %+v err %v", hosts, err)
	}
}

// Lab (17/12/2026): a Docker host whose firewall drops the closed ports and
// which serves only 3000, 5000 and 8080 was lost after 5 silent ports. A
// silent machine is now probed long enough to reach its services.
func TestFirewalledHostWithWebPortsIsFound(t *testing.T) {
	d := &fakeDialer{fn: func(addr string) (net.Conn, error) {
		if strings.HasSuffix(addr, ":8080") || strings.HasSuffix(addr, ":3000") {
			c, s := net.Pipe()
			go func() { _ = s.Close() }()
			return c, nil
		}
		return nil, os.ErrDeadlineExceeded
	}}
	ports := []int{21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 3000, 3389, 5000, 8080}
	hosts, _, err := newProber(d, 100).sweep(context.Background(), addrs("192.0.2.1"), ports)
	if err != nil || len(hosts) != 1 || len(hosts[0].Services) != 2 {
		t.Fatalf("hosts %+v err %v calls %v", hosts, err, d.calls)
	}
}

// An address with no machine on the link (no ARP answer) is left at once:
// the cost of an empty range does not grow with the silence limit.
func TestUnreachableAddressStopsAtOnce(t *testing.T) {
	d := &fakeDialer{fn: func(string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Err: syscall.EHOSTUNREACH}
	}}
	ports := []int{21, 22, 25, 80, 110, 143, 993, 995}
	hosts, st, err := newProber(d, 100).sweep(context.Background(), addrs("192.0.2.1"), ports)
	if err != nil || len(hosts) != 0 || len(d.calls) != 1 || st.SkippedSilent != len(ports)-1 {
		t.Fatalf("calls %v stats %+v hosts %v err %v", d.calls, st, hosts, err)
	}
}

// Lab (17/12/2026): an assessment cut 10.66.0.0/24 in /29 slices and the
// engine skipped the first and last address of each slice, as if each were
// a network of its own: 10.66.0.40 was never probed. Only a real network
// (/24 or wider) loses its network and broadcast addresses.
func TestExpandKeepsSliceBounds(t *testing.T) {
	got, err := expand([]string{"10.66.0.40/29"}, 16)
	if err != nil || len(got) != 8 || got[0].String() != "10.66.0.40" || got[7].String() != "10.66.0.47" {
		t.Fatalf("%v %v", got, err)
	}
	got, err = expand([]string{"10.66.0.0/24"}, 256)
	if err != nil || len(got) != 254 || got[0].String() != "10.66.0.1" || got[253].String() != "10.66.0.254" {
		t.Fatalf("%d addresses, %v", len(got), err)
	}
}
