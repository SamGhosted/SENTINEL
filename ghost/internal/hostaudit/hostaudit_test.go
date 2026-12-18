// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package hostaudit

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

type memJournal struct {
	events []audit.Event
	fail   error
}

func (j *memJournal) Append(_ context.Context, e audit.Event) (audit.Entry, error) {
	if j.fail != nil {
		return audit.Entry{}, j.fail
	}
	j.events = append(j.events, e)
	return audit.Entry{Seq: uint64(len(j.events)), Event: e}, nil
}

var fixedNow = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }

func write(t *testing.T, root, p, content string, mode os.FileMode) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(full, mode); err != nil {
		t.Fatal(err)
	}
}

// fixture builds a small fake Linux root.
func fixture(t *testing.T) string {
	root := t.TempDir()
	write(t, root, "/proc/sys/kernel/osrelease", "6.1.0-test\n", 0o644)
	write(t, root, "/etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n", 0o644)
	write(t, root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0:evil:/root:/bin/sh\nwww-data:x:33:33:www:/var/www:/usr/sbin/nologin\nalice:SECRETHASH:1000:1000:Alice Real Name:/home/alice:/bin/bash\n", 0o666)
	write(t, root, "/etc/group", "root:x:0:\nstaff:x:50:alice,bob\n", 0o644)
	write(t, root, "/etc/shadow", "root:$6$TOPSECRET:19000::::::\n", 0o644)
	write(t, root, "/etc/ssh/sshd_config", "# c\nPermitRootLogin yes\nPasswordAuthentication SECRETVALUE\n", 0o644)
	write(t, root, "/etc/ssh/ssh_host_ed25519_key", "PRIVATE KEY MATERIAL", 0o644)
	// 22 on all interfaces (sshd), 6379 redis on all interfaces, 5432 loopback, one established (ignored).
	write(t, root, "/proc/net/tcp", `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5001 1 0 100 0 0 10 0
   1: 00000000:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 5002 1 0 100 0 0 10 0
   2: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 5003 1 0 100 0 0 10 0
   3: 0100007F:0050 0100007F:9999 01 00000000:00000000 00:00000000 00000000     0        0 5004 1 0 100 0 0 10 0
`, 0o644)
	write(t, root, "/proc/net/tcp6", `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5005 1 0 100 0 0 10 0
`, 0o644)
	write(t, root, "/proc/net/udp", `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 5006 2 0 0
`, 0o644)
	write(t, root, "/proc/1/stat", "1 (init) S 0 1 1 0 -1\n", 0o644)
	write(t, root, "/proc/1/status", "Name:\tinit\nUid:\t0\t0\t0\t0\n", 0o644)
	write(t, root, "/proc/42/stat", "42 (my (weird) proc) S 1 42 42\n", 0o644)
	write(t, root, "/proc/42/status", "Uid:\t1000\t1000\t1000\t1000\n", 0o644)
	write(t, root, "/proc/42/cmdline", "secret-cmd --password=hunter2", 0o644)
	if err := os.MkdirAll(filepath.Join(root, "proc/42/fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[5001]", filepath.Join(root, "proc/42/fd/3")); err != nil {
		t.Fatal(err)
	}
	write(t, root, "/var/lib/dpkg/status", "Package: openssh-server\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1:9.2p1-2\nDescription: x\n long\n\nPackage: removed\nStatus: deinstall ok config-files\nVersion: 1\n\nPackage: bash\nStatus: install ok installed\nVersion: 5.2\n", 0o644)
	write(t, root, "/lib/apk/db/installed", "P:musl\nV:1.2.4-r2\nA:x86_64\nT:desc\n\nP:busybox\nV:1.36\n\n", 0o644)
	write(t, root, "/etc/systemd/system/multi-user.target.wants/ssh.service", "", 0o644)
	if err := os.Mkdir(filepath.Join(root, "tmp"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "tmp"), 0o777); err != nil {
		t.Fatal(err)
	}
	return root
}

func fixtureOptions(t *testing.T, j Journal) Options {
	return Options{
		OwnershipConfirmed: true, Operator: "alice", Journal: j, Clock: fixedNow, Root: fixture(t), Platform: "linux",
		Hostname: func() (string, error) { return "fixture-host", nil },
		Interfaces: func() ([]net.Interface, error) {
			return []net.Interface{{Name: "eth0", MTU: 1500, Flags: net.FlagUp}}, nil
		},
		Addrs: func(net.Interface) ([]net.Addr, error) {
			return []net.Addr{&net.IPNet{IP: net.ParseIP("192.0.2.10"), Mask: net.CIDRMask(24, 32)}}, nil
		},
	}
}

func TestFixtureInventory(t *testing.T) {
	j := &memJournal{}
	data, rep, err := Run(context.Background(), fixtureOptions(t, j))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Host.Distribution != "debian" || rep.Host.Version != "12" || rep.Host.Kernel != "6.1.0-test" || rep.Host.Hostname != "fixture-host" {
		t.Errorf("host: %+v", rep.Host)
	}
	if len(rep.Interfaces) != 1 || rep.Interfaces[0].Addresses[0] != "192.0.2.10/24" {
		t.Errorf("interfaces: %+v", rep.Interfaces)
	}
	has := func(proto string, port int, scope string) *Socket {
		for i, s := range rep.Sockets {
			if s.Protocol == proto && s.Port == port && s.Scope == scope {
				return &rep.Sockets[i]
			}
		}
		return nil
	}
	ssh := has("tcp", 22, "all-interfaces")
	if ssh == nil || ssh.Owner == nil || ssh.Owner.PID != 42 || ssh.Owner.Process != "my (weird) proc" || ssh.Owner.User != "alice" {
		t.Errorf("ssh socket: %+v", ssh)
	}
	if has("tcp", 6379, "all-interfaces") == nil || has("tcp", 5432, "loopback") == nil || has("udp", 68, "all-interfaces") == nil {
		t.Errorf("sockets: %+v", rep.Sockets)
	}
	if s := has("tcp6", 22, "loopback"); s == nil || s.Address != "::1" {
		t.Errorf("tcp6 socket: %+v", s)
	}
	if has("tcp", 80, "loopback") != nil {
		t.Error("an established connection must not be listed as listener")
	}
	if len(rep.Processes) != 2 || rep.Processes[1].Name != "my (weird) proc" || rep.Processes[1].PPID != 1 || rep.Processes[1].User != "alice" {
		t.Errorf("processes: %+v", rep.Processes)
	}
	if len(rep.Packages) != 4 {
		t.Errorf("packages: %+v", rep.Packages)
	}
	if len(rep.Services) != 1 || rep.Services[0] != "ssh.service" {
		t.Errorf("services: %v", rep.Services)
	}
	rules := map[string]int{}
	for _, o := range rep.Observations {
		rules[o.Rule]++
	}
	for _, r := range []string{RuleListeningService, RuleRiskyListener, RuleWeakPermission, RuleExtraRoot, RuleSSHRootLogin} {
		if rules[r] == 0 {
			t.Errorf("rule %s not observed: %v", r, rules)
		}
	}
	// No sensitive content in the evidence.
	for _, secret := range []string{"SECRETHASH", "TOPSECRET", "PRIVATE KEY MATERIAL", "hunter2", "Alice Real Name", "SECRETVALUE", "secret-cmd"} {
		if bytes.Contains(data, []byte(secret)) {
			t.Errorf("evidence leaks %q", secret)
		}
	}
	// Journal: start before done, counts and digest only.
	if len(j.events) != 2 || j.events[0].Kind != "hostaudit.start" || j.events[1].Kind != "hostaudit.done" {
		t.Fatalf("journal: %+v", j.events)
	}
	if j.events[1].Data["evidence_sha256"] == "" || strings.Contains(j.events[1].Data["evidence_sha256"], "alice") {
		t.Errorf("done entry: %+v", j.events[1].Data)
	}
}

func TestDeterministic(t *testing.T) {
	opt := fixtureOptions(t, &memJournal{})
	a, _, err := Run(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	opt.Journal = &memJournal{}
	b, _, err := Run(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Error("same machine state gave different bytes")
	}
}

func TestFindings(t *testing.T) {
	data, _, err := Run(context.Background(), fixtureOptions(t, &memJournal{}))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Findings(data)
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := Findings(data)
	if len(b.Findings) == 0 || !b.Complete || len(b.Findings) != len(b2.Findings) {
		t.Fatalf("batch: %d complete=%v", len(b.Findings), b.Complete)
	}
	rules := map[string]string{}
	for _, f := range b.Findings {
		rules[f.Rule] = string(f.Severity)
	}
	if rules[RuleWeakPermission] == "" || rules[RuleListeningService] != "info" {
		t.Errorf("rules: %v", rules)
	}
	if _, err := Findings([]byte(`{"format":"x"}`)); err == nil {
		t.Error("unknown field/format accepted")
	}
	if _, err := Findings(nil); err == nil {
		t.Error("empty evidence accepted")
	}
}

func TestFailClosed(t *testing.T) {
	ctx := context.Background()
	base := fixtureOptions(t, &memJournal{})
	noAuth := base
	noAuth.OwnershipConfirmed = false
	if _, _, err := Run(ctx, noAuth); !errors.Is(err, ErrNotAuthorized) {
		t.Errorf("no authorization: %v", err)
	}
	noOp := base
	noOp.Operator = " "
	if _, _, err := Run(ctx, noOp); !errors.Is(err, ErrNotAuthorized) {
		t.Errorf("no operator: %v", err)
	}
	noJ := base
	noJ.Journal = nil
	if _, _, err := Run(ctx, noJ); err == nil {
		t.Error("no journal accepted")
	}
	// A journal that refuses: nothing must have been read.
	read := false
	refuse := base
	refuse.Journal = &memJournal{fail: errors.New("ledger down")}
	refuse.Hostname = func() (string, error) { read = true; return "", nil }
	if _, _, err := Run(ctx, refuse); err == nil || read {
		t.Errorf("journal refusal: err=%v read=%v", err, read)
	}
	// Cancelled context: no evidence.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := Run(cctx, base); err == nil {
		t.Error("cancelled context accepted")
	}
}

func TestBoundsAndSanitizing(t *testing.T) {
	opt := fixtureOptions(t, &memJournal{})
	opt.MaxEntries = 1
	_, rep, err := Run(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Sockets) != 1 || len(rep.Packages) != 1 || len(rep.Users) != 1 {
		t.Errorf("bounds: %d %d %d", len(rep.Sockets), len(rep.Packages), len(rep.Users))
	}
	cut := 0
	for _, s := range rep.Sections {
		if s.Status == StatusPartial {
			cut++
		}
	}
	if cut == 0 {
		t.Error("cut sections are not marked partial")
	}
	if got := oneLine("a\r\nb\x00c" + strings.Repeat("é", 200)); strings.ContainsAny(got, "\r\n\x00") || len(got) > maxField+4 {
		t.Errorf("oneLine: %q", got)
	}
}

func TestUnsupportedPlatformDegrades(t *testing.T) {
	opt := fixtureOptions(t, &memJournal{})
	opt.Platform = "windows"
	_, rep, err := Run(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Host.OS != "windows" || len(rep.Sockets) != 0 {
		t.Errorf("host/sockets: %+v", rep.Host)
	}
	un := 0
	for _, s := range rep.Sections {
		if s.Status == StatusUnavailable {
			un++
		}
	}
	if un < 5 {
		t.Errorf("sections: %+v", rep.Sections)
	}
}

func TestParseHexEndpoint(t *testing.T) {
	for in, want := range map[string]string{
		"0100007F:0016":                         "127.0.0.1:22",
		"00000000:0050":                         "0.0.0.0:80",
		"00000000000000000000000001000000:01BB": "::1:443",
	} {
		a, p, ok := parseHexEndpoint(in)
		if !ok || a.String()+":"+itoa(p) != want {
			t.Errorf("%s: got %v %d %v want %s", in, a, p, ok, want)
		}
	}
	for _, bad := range []string{"", "zz:10", "0100007F", "0100007F:ZZZZ", "01007F:0016"} {
		if _, _, ok := parseHexEndpoint(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

func TestRealMachine(t *testing.T) {
	if _, err := os.Stat("/proc/net/tcp"); err != nil {
		t.Skip("no /proc")
	}
	j := &memJournal{}
	data, rep, err := Run(context.Background(), Options{OwnershipConfirmed: true, Operator: "test", Journal: j})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Host.OS != "linux" || rep.Host.Hostname == "" || len(rep.Interfaces) == 0 || len(rep.Processes) == 0 {
		t.Errorf("real host: %+v procs=%d", rep.Host, len(rep.Processes))
	}
	if _, err := Findings(data); err != nil {
		t.Fatal(err)
	}
	t.Logf("real machine: %s %s, %d interfaces, %d sockets, %d processes, %d packages, %d users, %d observations",
		rep.Host.Distribution, rep.Host.Version, len(rep.Interfaces), len(rep.Sockets), len(rep.Processes), len(rep.Packages), len(rep.Users), len(rep.Observations))
	for _, s := range rep.Sections {
		t.Logf("section %s: %s (%d) %s", s.Name, s.Status, s.Count, s.Note)
	}
}
