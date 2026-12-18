// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package av

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func rec(id string) Record {
	return Record{ID: id, Severity: 2, Line: "malware.detected id=" + id, Event: []byte(`{"id":"` + id + `"}`), Queued: time.Now().UTC()}
}

func openOB(t *testing.T, dir string, max int) *Outbox {
	t.Helper()
	o, err := OpenOutbox(dir, max, 0)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// The ledger refuses: nothing is sent, the loss is counted, the agent says
// it is degraded (A1: no detection without its trace).
func TestJournalDownNothingSent(t *testing.T) {
	a, _, sent, _ := newAgent(t)
	a.Journal = downJournal{}
	w := a.Cfg.Watch[0]
	_ = os.WriteFile(filepath.Join(w, "eicar.com"), []byte(eicar), 0o600)
	ds, err := a.WatchOnce(context.Background())
	if err == nil || len(ds) == 0 {
		t.Fatalf("detections %d, err %v", len(ds), err)
	}
	if _, err := Flush(context.Background(), a.Outbox, a.Transport, 0); err != nil {
		t.Fatal(err)
	}
	if len(*sent) != 0 {
		t.Fatalf("sent without a trace: %v", *sent)
	}
	st := a.Status()
	if !st.Health.Degraded || st.Health.JournalErrors != 1 || st.Queue.Lost[LostJournal] != len(ds) || st.Queue.Pending != 0 {
		t.Fatalf("%+v", st)
	}
	if !strings.Contains(st.Health.LastError, "journal") {
		t.Fatalf("last error %q", st.Health.LastError)
	}
	// The ledger is back: the file whose detection was not reported is
	// examined again; the degraded state clears, the losses stay counted.
	a.Journal = &memJournal{}
	again, err := a.WatchOnce(context.Background())
	if err != nil || len(again) != len(ds) {
		t.Fatalf("unreported file not examined again: %d, %v", len(again), err)
	}
	_ = os.WriteFile(filepath.Join(w, "eicar2.com"), []byte(eicar+" "), 0o600)
	if _, err := a.WatchOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	st = a.Status()
	if st.Health.Degraded || st.Queue.Lost[LostJournal] != len(ds) || st.Queue.Pending == 0 {
		t.Fatalf("after recovery: %+v", st)
	}
}

// Network cut, then restart of the agent, then network back: every event
// arrives once, with its identifier, and the counters survive.
func TestNetworkCutRestartThenDelivered(t *testing.T) {
	dir := t.TempDir()
	o := openOB(t, dir, 0)
	for _, id := range []string{"ga-000000000001", "ga-000000000002", "ga-000000000003"} {
		if err := o.Add(rec(id)); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	tr := &lineTransport{lines: &got, fail: errors.New("connection refused")}
	if _, err := Flush(context.Background(), o, tr, 2); err == nil {
		t.Fatal("cut network: flush reported success")
	}
	if c := o.Counters(); c.Pending != 3 || c.Sent != 0 {
		t.Fatalf("after the cut: %+v", c)
	}
	_ = o.Close() // the agent restarts

	o = openOB(t, dir, 0)
	tr.fail = nil
	n, err := Flush(context.Background(), o, tr, 2)
	if err != nil || n != 3 || len(got) != 3 {
		t.Fatalf("after the restart: %d sent, %v, %v", n, err, got)
	}
	if !strings.Contains(got[0], "ga-000000000001") || !strings.Contains(got[2], "ga-000000000003") {
		t.Fatalf("order or identifiers lost: %v", got)
	}
	_ = o.Close()
	o = openOB(t, dir, 0)
	defer o.Close()
	if c := o.Counters(); c.Pending != 0 || c.Sent != 3 {
		t.Fatalf("counters after a second restart: %+v", c)
	}
}

// Answer lost after the collector took the batch: the records stay and are
// resent with the same identifiers (the collector refuses the copies).
func TestLostAnswerResendsSameIDs(t *testing.T) {
	o := openOB(t, t.TempDir(), 0)
	defer o.Close()
	_ = o.Add(rec("ga-00000000000a"))
	first := o.Peek(10)
	// Transport delivered but the acknowledgement never came: no Ack.
	second := o.Peek(10)
	if len(first) != 1 || len(second) != 1 || first[0].ID != second[0].ID {
		t.Fatalf("%v / %v", first, second)
	}
	// A duplicate add (same identifier) is not queued twice.
	_ = o.Add(rec("ga-00000000000a"))
	if c := o.Counters(); c.Pending != 1 {
		t.Fatalf("duplicate queued: %+v", c)
	}
	// Acknowledging twice counts once.
	_ = o.Ack([]string{"ga-00000000000a"})
	_ = o.Ack([]string{"ga-00000000000a"})
	if c := o.Counters(); c.Pending != 0 || c.Sent != 1 {
		t.Fatalf("%+v", c)
	}
}

// Bounds: a record beyond them is refused and counted, durably.
func TestQueueFullCounted(t *testing.T) {
	dir := t.TempDir()
	o := openOB(t, dir, 2)
	_ = o.Add(rec("ga-000000000001"))
	_ = o.Add(rec("ga-000000000002"))
	if err := o.Add(rec("ga-000000000003")); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("third record: %v", err)
	}
	_ = o.Close()
	o = openOB(t, dir, 2)
	defer o.Close()
	if c := o.Counters(); c.Pending != 2 || c.Lost[LostQueueFull] != 1 {
		t.Fatalf("%+v", c)
	}
}

// The outbox file cannot be written (disk full, file system read-only):
// the record is refused, the loss counted, and the agent degraded.
func TestQueueWriteFailure(t *testing.T) {
	a, _, _, j := newAgent(t)
	_ = a.Outbox.f.Close() // every write now fails
	w := a.Cfg.Watch[0]
	_ = os.WriteFile(filepath.Join(w, "eicar.com"), []byte(eicar), 0o600)
	if _, err := a.WatchOnce(context.Background()); err == nil {
		t.Fatal("unqueued detection reported as done")
	}
	st := a.Status()
	if !st.Health.Degraded || st.Queue.Lost[LostQueueWrite] == 0 {
		t.Fatalf("%+v", st)
	}
	// The detection is in the ledger all the same.
	if !strings.Contains(strings.Join(j.kinds, ","), "av.detection") {
		t.Fatalf("journal %v", j.kinds)
	}
}

// A torn last line (crash while writing) is ignored; damage elsewhere sets
// the file aside, counts the loss and lets the agent go on.
func TestTornAndDamagedOutbox(t *testing.T) {
	dir := t.TempDir()
	o := openOB(t, dir, 0)
	_ = o.Add(rec("ga-000000000001"))
	_ = o.Close()
	p := filepath.Join(dir, "outbox.jsonl")
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString(`{"op":"add","rec":{"id":"ga-0000`)
	_ = f.Close()
	o = openOB(t, dir, 0)
	if c := o.Counters(); c.Pending != 1 || c.LostTotal() != 0 {
		t.Fatalf("torn tail: %+v", c)
	}
	_ = o.Close()

	raw, _ := os.ReadFile(p)
	_ = os.WriteFile(p, append([]byte("garbage\n"), raw...), 0o600)
	o = openOB(t, dir, 0)
	defer o.Close()
	if c := o.Counters(); c.Pending != 0 || c.Lost[LostQueueDamaged] != 1 {
		t.Fatalf("damaged: %+v", c)
	}
	aside, _ := filepath.Glob(p + ".damaged-*")
	if len(aside) != 1 {
		t.Fatalf("damaged file not kept for review: %v", aside)
	}
	if err := o.Add(rec("ga-000000000009")); err != nil {
		t.Fatalf("outbox unusable after the damage: %v", err)
	}
}

// Compaction keeps the waiting records and the counters.
func TestCompaction(t *testing.T) {
	dir := t.TempDir()
	o := openOB(t, dir, 0)
	big := strings.Repeat("x", 64<<10)
	for i := range 80 { // ~5 MiB written, then acknowledged
		r := rec("ga-b" + strings.Repeat("0", 10) + string(rune('a'+i%26)) + string(rune('a'+i/26)))
		r.Line = big
		if err := o.Add(r); err != nil {
			t.Fatal(err)
		}
		if i < 79 {
			if err := o.Ack([]string{r.ID}); err != nil {
				t.Fatal(err)
			}
		}
	}
	_ = o.Close()
	fi, _ := os.Stat(filepath.Join(dir, "outbox.jsonl"))
	if fi.Size() > compactAbove {
		t.Fatalf("not compacted: %d bytes", fi.Size())
	}
	o = openOB(t, dir, 0)
	defer o.Close()
	if c := o.Counters(); c.Pending != 1 || c.Sent != 79 {
		t.Fatalf("%+v", c)
	}
}

func TestBackoffBounded(t *testing.T) {
	for n := 0; n < 40; n++ {
		d := Backoff(n)
		if d <= 0 || d > 5*time.Minute+time.Second {
			t.Fatalf("backoff(%d) = %v", n, d)
		}
	}
}

// A write cut short (disk full) leaves a fragment: the next write removes
// it, and the file stays readable (found in the laboratory, 1 December).
func TestFragmentRemovedBeforeNextWrite(t *testing.T) {
	dir := t.TempDir()
	o := openOB(t, dir, 0)
	_ = o.Add(rec("ga-000000000001"))
	f, _ := os.OpenFile(filepath.Join(dir, "outbox.jsonl"), os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString(`{"op":"add","rec":{"id":"ga-0000000`) // what ENOSPC left
	_ = f.Close()
	if err := o.Add(rec("ga-000000000002")); err != nil {
		t.Fatal(err)
	}
	_ = o.Close()
	if _, err := ReadCounters(dir); err != nil {
		t.Fatalf("file unreadable after a fragment: %v", err)
	}
	o = openOB(t, dir, 0)
	defer o.Close()
	if c := o.Counters(); c.Pending != 2 || c.LostTotal() != 0 {
		t.Fatalf("%+v", c)
	}
}
