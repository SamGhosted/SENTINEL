// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package linuxagent

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, root, rel, data string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func stat(pid, ppid int, comm string, start int) string {
	f := []string{"S", itoa(ppid)}
	for len(f) < 19 {
		f = append(f, "0")
	}
	f = append(f, itoa(start))
	return itoa(pid) + " (" + comm + ") " + strings.Join(f, " ")
}

func itoa(i int) string { return strconv.Itoa(i) }

func fixture(t *testing.T) string {
	root := t.TempDir()
	write(t, root, "etc/passwd", "root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n")
	write(t, root, "proc/1/stat", stat(1, 0, "systemd", 10))
	write(t, root, "proc/1/cmdline", "/sbin/init\x00")
	write(t, root, "proc/1/status", "Name:\tsystemd\nUid:\t0\t0\t0\t0\n")
	write(t, root, "proc/net/tcp", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0\n")
	write(t, root, "proc/modules", "ext4 1 0 - Live 0x0\n")
	write(t, root, "etc/crontab", "0 * * * * root run-parts /etc/cron.hourly\n")
	write(t, root, "etc/systemd/system/backup.timer", "[Timer]\nOnCalendar=daily\n")
	return root
}

func TestCollectAndDiff(t *testing.T) {
	root := fixture(t)
	c := Config{Root: root, Host: "LNX1", PseudonymKey: []byte("k")}
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	s1, err := c.Collect()
	if err != nil {
		t.Fatal(err)
	}
	inv := c.Diff(Snapshot{}, s1, now)
	actions := map[string]int{}
	for _, r := range inv {
		actions[r.Action]++
	}
	if actions["network.listen"] != 1 || actions["kernel.module.present"] != 1 || actions["task.present"] != 2 || actions["process.start"] != 0 {
		t.Fatalf("inventory: %v", actions)
	}
	// A new process (child of systemd, with a secret on its command line),
	// a module and a timer appear; an outgoing connection opens.
	write(t, root, "proc/42/stat", stat(42, 1, "mysql", 99))
	write(t, root, "proc/42/cmdline", "mysql\x00-uadmin\x00-pS3cret\x00--password=hunter2\x00bob@example.com\x00")
	write(t, root, "proc/42/status", "Uid:\t1000\t1000\t1000\t1000\n")
	write(t, root, "proc/modules", "ext4 1 0 - Live 0x0\nrootkit 1 0 - Live 0x0\n")
	write(t, root, "etc/systemd/system/evil.timer", "[Timer]\nOnBootSec=1\n")
	write(t, root, "proc/net/tcp", "  sl\n   0: 00000000:0016 00000000:0000 0A 0 0 0 0     0\n   1: 0100007F:C350 0A0A0A0A:01BB 01 0 0 0 0  1000\n")
	s2, _ := c.Collect()
	evs := c.Diff(s1, s2, now.Add(time.Minute))
	var proc, conn, mod, task *Record
	for i := range evs {
		switch evs[i].Action {
		case "process.start":
			proc = &evs[i]
		case "network.connection":
			conn = &evs[i]
		case "kernel.module.loaded":
			mod = &evs[i]
		case "task.created":
			task = &evs[i]
		}
	}
	if proc == nil || conn == nil || mod == nil || task == nil {
		t.Fatalf("missing events: %+v", evs)
	}
	cl := proc.Attrs["cmdline"]
	if strings.Contains(cl, "S3cret") || strings.Contains(cl, "hunter2") || strings.Contains(cl, "bob@example.com") {
		t.Fatalf("secret kept: %q", cl)
	}
	if proc.Attrs["parent"] != "systemd" || proc.Attrs["ppid"] != "1" || strings.Contains(proc.User, "alice") || !strings.HasPrefix(proc.User, "u-") {
		t.Fatalf("process: %+v", proc)
	}
	if conn.SrcIP != "127.0.0.1" || *conn.SrcPort != 50000 || conn.DstIP != "10.10.10.10" || *conn.DstPort != 443 {
		t.Fatalf("connection: %+v", conn)
	}
	if mod.Attrs["module"] != "rootkit" || task.Attrs["scheduler"] != "systemd" {
		t.Fatalf("module/task: %+v %+v", mod, task)
	}
	// Stable identifiers: the same change gives the same id.
	again := c.Diff(s1, s2, now.Add(2*time.Minute))
	if again[0].ID != evs[0].ID {
		t.Fatal("identifier not stable")
	}
}

func TestAuthLog(t *testing.T) {
	root := t.TempDir()
	write(t, root, "var/log/auth.log", strings.Join([]string{
		"Dec 10 10:00:01 lnx sshd[123]: Accepted publickey for alice from 10.0.0.5 port 50022 ssh2",
		"Dec 10 10:00:02 lnx sshd[124]: Failed password for invalid user admin from 10.0.0.6 port 40000 ssh2",
		"Dec 10 10:00:03 lnx sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/mysql -pTopSecret",
		"Dec 10 10:00:04 lnx CRON[1]: pam_unix(cron:session): session opened",
	}, "\n")+"\n")
	c := Config{Root: root, Host: "lnx"}
	recs, off, err := c.Auth("var/log/auth.log", 0, time.Now())
	if err != nil || len(recs) != 3 {
		t.Fatalf("%v %d", err, len(recs))
	}
	if recs[0].Outcome != "success" || recs[1].Outcome != "failure" || recs[1].User != "admin" || strings.Contains(recs[2].Attrs["command"], "TopSecret") {
		t.Fatalf("%+v", recs)
	}
	more, off2, _ := c.Auth("var/log/auth.log", off, time.Now())
	if len(more) != 0 || off2 != off {
		t.Fatal("lines read twice")
	}
	again, _, _ := c.Auth("var/log/auth.log", 0, time.Now())
	if again[0].ID != recs[0].ID {
		t.Fatal("unstable auth id")
	}
}

func TestFilter(t *testing.T) {
	in := "curl -H 'Authorization: Bearer abc.def' https://u:pw@host/x?token=zz --api-key k1 jo@x.fr"
	out := Filter(in)
	for _, bad := range []string{"abc.def", ":pw@", "zz", "k1", "jo@x.fr"} {
		if strings.Contains(out, bad) {
			t.Fatalf("%q kept in %q", bad, out)
		}
	}
}

// BenchmarkCollect measures one collection of the real host (B8).
func BenchmarkCollect(b *testing.B) {
	if _, err := os.Stat("/proc/self/stat"); err != nil {
		b.Skip("no procfs")
	}
	c := Config{Root: "/", Host: "bench"}
	prev, _ := c.Collect()
	b.ReportAllocs()
	for b.Loop() {
		cur, err := c.Collect()
		if err != nil {
			b.Fatal(err)
		}
		_ = c.Diff(prev, cur, time.Now())
		prev = cur
	}
}
