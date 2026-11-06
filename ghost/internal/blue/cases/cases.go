// Package cases is the digital investigation of the blue module (palier
// D6): case management, collection of artifacts, chain of custody and the
// timeline of a case.
//
// A case gathers what an investigation needs: the alerts it covers, the
// notes of the analysts, its status, and artifacts — frozen copies of the
// evidence (stored events, the evidence of an alert) whose SHA-256 digest
// is fixed when they are collected.
//
// Integrity and chain of custody:
//   - every change of a case (opening, alert linked, note, status, artifact
//     collected, verification, export) is an entry of a hash-chained book,
//     never rewritten: the history of a case is complete, and a modified
//     book refuses to open;
//   - each entry is journaled in the GHOST ledger BEFORE it is written: who,
//     when, which case, and for an artifact its digest and size — never its
//     content. The ledger, signed and anchored, is the independent record
//     of the custody;
//   - an artifact is written once, under its digest (content addressing),
//     mode 0600; verifying a case recomputes every digest and compares it
//     with the custody record.
//
// No sensitive data reaches the ledger: case content, notes and artifacts
// stay in the data directory; the ledger only names them and their digests.
// Reading a case, its timeline or an export shows client data: the caller
// journals it first. A case acts on no monitored system.
package cases

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/persist"
)

// Status of a case.
type Status string

const (
	StatusOpen      Status = "open"
	StatusContained Status = "contained" // the threat is contained, analysis goes on
	StatusClosed    Status = "closed"
)

// Entry kinds of the book (and of the ledger, prefixed "blue.case.").
const (
	KindOpened    = "opened"
	KindLinked    = "alert.linked"
	KindNote      = "note"
	KindStatus    = "status"
	KindCollected = "artifact.collected"
	KindVerified  = "verified"
	KindExported  = "exported"
)

// LedgerPrefix prefixes the ledger kinds of the cases.
const LedgerPrefix = "blue.case."

// Entry is one step of a case's history (and of its chain of custody).
type Entry struct {
	Case string            `json:"case"`
	N    int               `json:"n"` // position in the case's history, from 1
	Kind string            `json:"kind"`
	By   string            `json:"by"`
	At   time.Time         `json:"at"`
	Data map[string]string `json:"data,omitempty"`
}

// Note is an analyst's note.
type Note struct {
	By   string    `json:"by"`
	At   time.Time `json:"at"`
	Text string    `json:"text"`
}

// Artifact is a frozen piece of evidence.
type Artifact struct {
	ID          string    `json:"id"`     // "art-" + the first 16 hex digits of the digest
	Digest      string    `json:"digest"` // SHA-256 of the content, hex
	Size        int64     `json:"size"`
	Events      int       `json:"events"`
	Label       string    `json:"label"`
	Source      string    `json:"source"` // what it was collected from ("query", "alert")
	CollectedBy string    `json:"collected_by"`
	CollectedAt time.Time `json:"collected_at"`
}

// Case is the state of one case, rebuilt from its history.
type Case struct {
	ID        string     `json:"id"`
	Org       string     `json:"org"`
	Title     string     `json:"title"`
	Severity  string     `json:"severity"`
	Status    Status     `json:"status"`
	Owner     string     `json:"owner"` // who opened it
	Opened    time.Time  `json:"opened"`
	Updated   time.Time  `json:"updated"`
	Alerts    []string   `json:"alerts"`
	Notes     []Note     `json:"notes"`
	Artifacts []Artifact `json:"artifacts"`
	History   []Entry    `json:"history"`
}

// Bounds.
const (
	MaxCases        = 10_000
	MaxEntries      = 5_000 // per case
	MaxArtifacts    = 200   // per case
	MaxArtifactSize = 64 << 20
	MaxAlerts       = 500 // per case
	maxText         = 4000
	maxTitle        = 160
)

// Errors.
var (
	ErrUnknownCase = errors.New("cases: unknown case")
	ErrClosed      = errors.New("cases: the case is closed (reopen it first)")
	ErrInvalid     = errors.New("cases: invalid input")
	ErrFull        = errors.New("cases: bound reached")
)

var (
	orgRE      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	alertRE    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	caseRE     = regexp.MustCompile(`^case-[0-9a-f]{16}$`)
	digestRE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	severities = map[string]bool{"info": true, "low": true, "medium": true, "high": true, "critical": true}
)

func printable(s string, max int, multiline bool) bool {
	if len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == '\n' && multiline {
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c {
			return false
		}
	}
	return true
}

// Config configures a Book.
type Config struct {
	Dir     string // created 0700: book.jsonl and artifacts/
	Journal monitor.JournalFunc
	Clock   monitor.Clock
}

// Book holds the cases.
type Book struct {
	cfg   Config
	mu    sync.Mutex
	j     *persist.Journal
	cases map[string]*Case
	order []string
}

const label = "ghost-blue-cases"

// Open opens (or creates) the book, verifies it and rebuilds the cases.
func Open(cfg Config) (*Book, error) {
	if cfg.Dir == "" || cfg.Journal == nil || cfg.Clock == nil {
		return nil, errors.New("cases: a directory, a journal and a clock are required")
	}
	if err := os.MkdirAll(filepath.Join(cfg.Dir, "artifacts"), 0o700); err != nil {
		return nil, err
	}
	j, datas, err := persist.Open(filepath.Join(cfg.Dir, "book.jsonl"), label)
	if err != nil {
		return nil, fmt.Errorf("cases: book: %w", err)
	}
	b := &Book{cfg: cfg, j: j, cases: map[string]*Case{}}
	for i, d := range datas {
		var e Entry
		if err := json.Unmarshal(d, &e); err != nil {
			_ = j.Close()
			return nil, fmt.Errorf("cases: book entry %d unreadable", i+1)
		}
		if err := b.apply(e); err != nil {
			_ = j.Close()
			return nil, fmt.Errorf("cases: book entry %d: %w", i+1, err)
		}
	}
	return b, nil
}

// Close releases the book.
func (b *Book) Close() error { return b.j.Close() }

// apply replays one entry on the state. It checks the sequence of the
// case's history, so that a book with entries removed or reordered (even
// with a recomputed chain) does not rebuild silently.
func (b *Book) apply(e Entry) error {
	c, ok := b.cases[e.Case]
	if e.Kind == KindOpened {
		if ok || e.N != 1 || !caseRE.MatchString(e.Case) {
			return errors.New("invalid opening")
		}
		c = &Case{ID: e.Case, Org: e.Data["org"], Title: e.Data["title"], Severity: e.Data["severity"], Status: StatusOpen,
			Owner: e.By, Opened: e.At, Alerts: []string{}, Notes: []Note{}, Artifacts: []Artifact{}}
		b.cases[e.Case] = c
		b.order = append(b.order, e.Case)
	} else if !ok || e.N != len(c.History)+1 {
		return errors.New("entry out of sequence")
	}
	// The entries are checked as when they were recorded: the book is
	// chained, not signed, and an artifact's digest names a file.
	if e.By == "" {
		return errors.New("entry without its author")
	}
	switch e.Kind {
	case KindOpened:
		if !orgRE.MatchString(c.Org) || !severities[c.Severity] || !printable(c.Title, maxTitle, false) {
			return errors.New("invalid opening")
		}
	case KindVerified, KindExported:
	case KindLinked:
		if !alertRE.MatchString(e.Data["alert"]) {
			return errors.New("invalid alert")
		}
		c.Alerts = append(c.Alerts, e.Data["alert"])
	case KindNote:
		if !printable(e.Data["text"], maxText, true) {
			return errors.New("invalid note")
		}
		c.Notes = append(c.Notes, Note{By: e.By, At: e.At, Text: e.Data["text"]})
	case KindStatus:
		st := Status(e.Data["status"])
		if st != StatusOpen && st != StatusContained && st != StatusClosed {
			return errors.New("invalid status")
		}
		c.Status = st
	case KindCollected:
		size, serr := strconv.ParseInt(e.Data["size"], 10, 64)
		n, nerr := strconv.Atoi(e.Data["events"])
		d := e.Data["digest"]
		if serr != nil || nerr != nil || size < 1 || size > MaxArtifactSize || n < 1 || !digestRE.MatchString(d) || e.Data["artifact"] != "art-"+d[:16] {
			return errors.New("invalid artifact")
		}
		c.Artifacts = append(c.Artifacts, Artifact{ID: e.Data["artifact"], Digest: e.Data["digest"], Size: size, Events: n,
			Label: e.Data["label"], Source: e.Data["source"], CollectedBy: e.By, CollectedAt: e.At})
	default:
		return fmt.Errorf("unknown kind %q", e.Kind)
	}
	c.History = append(c.History, e)
	c.Updated = e.At
	return nil
}

// record journals an entry in the ledger, writes it to the book, then
// applies it. ledgerData is what the ledger receives (never content).
// b.mu is held.
func (b *Book) record(ctx context.Context, e Entry, ledgerData map[string]string) error {
	ld := map[string]string{"case": e.Case, "n": strconv.Itoa(e.N)}
	for k, v := range ledgerData {
		ld[k] = v
	}
	if err := b.cfg.Journal(ctx, LedgerPrefix+e.Kind, "", e.By, ld); err != nil {
		return fmt.Errorf("cases: not journaled, nothing recorded: %w", err)
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if err := b.j.Append(raw); err != nil {
		return fmt.Errorf("cases: book: %w", err)
	}
	return b.apply(e)
}

func (b *Book) caseFor(id string, writable bool) (*Case, error) {
	c, ok := b.cases[id]
	if !ok {
		return nil, ErrUnknownCase
	}
	if writable && c.Status == StatusClosed {
		return nil, ErrClosed
	}
	if writable && len(c.History) >= MaxEntries {
		return nil, fmt.Errorf("%w: %d entries in the case", ErrFull, MaxEntries)
	}
	return c, nil
}

func (b *Book) entry(c *Case, id, kind, who string, data map[string]string) Entry {
	n := 1
	if c != nil {
		n = len(c.History) + 1
	}
	return Entry{Case: id, N: n, Kind: kind, By: who, At: b.cfg.Clock.Now().UTC(), Data: data}
}

// OpenCase opens a case for org.
func (b *Book) OpenCase(ctx context.Context, org, title, severity, who string) (Case, error) {
	if who == "" {
		return Case{}, fmt.Errorf("%w: who opens the case is required", ErrInvalid)
	}
	if !orgRE.MatchString(org) || title == "" || !printable(title, maxTitle, false) || !severities[severity] {
		return Case{}, fmt.Errorf("%w: an organization, a printable title (at most %d bytes) and a severity (info … critical) are required", ErrInvalid, maxTitle)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.cases) >= MaxCases {
		return Case{}, fmt.Errorf("%w: %d cases", ErrFull, MaxCases)
	}
	now := b.cfg.Clock.Now().UTC()
	sum := sha256.Sum256([]byte(org + "\x00" + title + "\x00" + who + "\x00" + now.Format(time.RFC3339Nano) + "\x00" + strconv.Itoa(len(b.cases))))
	id := "case-" + hex.EncodeToString(sum[:])[:16]
	e := b.entry(nil, id, KindOpened, who, map[string]string{"org": org, "title": title, "severity": severity})
	if err := b.record(ctx, e, map[string]string{"org": org, "severity": severity}); err != nil {
		return Case{}, err
	}
	return cloneCase(b.cases[id]), nil
}

// LinkAlert adds an alert of the case's organization (the caller checks
// the alert's organization: alertOrg).
func (b *Book) LinkAlert(ctx context.Context, id, alert, alertOrg, who string) (Case, error) {
	if who == "" || !alertRE.MatchString(alert) {
		return Case{}, fmt.Errorf("%w: an alert identifier and who links it are required", ErrInvalid)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	c, err := b.caseFor(id, true)
	if err != nil {
		return Case{}, err
	}
	if alertOrg != c.Org {
		return Case{}, fmt.Errorf("%w: the alert belongs to another organization", ErrInvalid)
	}
	for _, a := range c.Alerts {
		if a == alert {
			return cloneCase(c), nil
		}
	}
	if len(c.Alerts) >= MaxAlerts {
		return Case{}, fmt.Errorf("%w: %d alerts in the case", ErrFull, MaxAlerts)
	}
	if err := b.record(ctx, b.entry(c, id, KindLinked, who, map[string]string{"alert": alert}), map[string]string{"alert": alert}); err != nil {
		return Case{}, err
	}
	return cloneCase(c), nil
}

// AddNote records an analyst's note (its text stays out of the ledger).
func (b *Book) AddNote(ctx context.Context, id, text, who string) (Case, error) {
	if who == "" || text == "" || !printable(text, maxText, true) {
		return Case{}, fmt.Errorf("%w: a note is 1 to %d bytes of printable text, by someone", ErrInvalid, maxText)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	c, err := b.caseFor(id, true)
	if err != nil {
		return Case{}, err
	}
	d := sha256.Sum256([]byte(text))
	if err := b.record(ctx, b.entry(c, id, KindNote, who, map[string]string{"text": text}),
		map[string]string{"note_digest": hex.EncodeToString(d[:])}); err != nil {
		return Case{}, err
	}
	return cloneCase(c), nil
}

// SetStatus changes the status (any change, recorded with its reason). A
// closed case only accepts reopening.
func (b *Book) SetStatus(ctx context.Context, id string, st Status, reason, who string) (Case, error) {
	if who == "" || (st != StatusOpen && st != StatusContained && st != StatusClosed) || !printable(reason, 500, false) {
		return Case{}, fmt.Errorf("%w: status open, contained or closed, by someone, with a printable reason", ErrInvalid)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	c, err := b.caseFor(id, false)
	if err != nil {
		return Case{}, err
	}
	if c.Status == StatusClosed && st != StatusOpen {
		return Case{}, ErrClosed
	}
	if c.Status == st {
		return cloneCase(c), nil
	}
	if err := b.record(ctx, b.entry(c, id, KindStatus, who, map[string]string{"status": string(st), "from": string(c.Status), "reason": reason}),
		map[string]string{"status": string(st), "from": string(c.Status)}); err != nil {
		return Case{}, err
	}
	return cloneCase(c), nil
}

func (b *Book) artifactPath(digest string) string {
	return filepath.Join(b.cfg.Dir, "artifacts", digest+".json")
}

// Collect freezes events as an artifact of the case: the content is
// written once under its digest, then the collection is journaled (digest,
// size, count, source, who) and recorded. Events of another organization
// are refused.
func (b *Book) Collect(ctx context.Context, id string, events []monitor.Event, source, lbl, who string) (Artifact, error) {
	if who == "" || !printable(lbl, maxTitle, false) || (source != "query" && source != "alert") {
		return Artifact{}, fmt.Errorf("%w: who collects, a printable label and a known source are required", ErrInvalid)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	c, err := b.caseFor(id, true)
	if err != nil {
		return Artifact{}, err
	}
	if len(c.Artifacts) >= MaxArtifacts {
		return Artifact{}, fmt.Errorf("%w: %d artifacts in the case", ErrFull, MaxArtifacts)
	}
	if len(events) == 0 {
		return Artifact{}, fmt.Errorf("%w: nothing to collect", ErrInvalid)
	}
	for _, e := range events {
		if e.Org != c.Org {
			return Artifact{}, fmt.Errorf("%w: an event belongs to another organization", ErrInvalid)
		}
	}
	content, err := json.Marshal(events)
	if err != nil {
		return Artifact{}, err
	}
	if len(content) > MaxArtifactSize {
		return Artifact{}, fmt.Errorf("%w: artifact larger than %d bytes", ErrFull, MaxArtifactSize)
	}
	sum := sha256.Sum256(content)
	digest := hex.EncodeToString(sum[:])
	for _, a := range c.Artifacts {
		if a.Digest == digest {
			return a, nil // already in the case
		}
	}
	if err := b.writeOnce(digest, content); err != nil {
		return Artifact{}, err
	}
	art := Artifact{ID: "art-" + digest[:16], Digest: digest, Size: int64(len(content)), Events: len(events), Label: lbl, Source: source}
	data := map[string]string{"artifact": art.ID, "digest": digest, "size": strconv.FormatInt(art.Size, 10),
		"events": strconv.Itoa(art.Events), "source": source}
	book := map[string]string{"label": lbl}
	for k, v := range data {
		book[k] = v
	}
	if err := b.record(ctx, b.entry(c, id, KindCollected, who, book), data); err != nil {
		return Artifact{}, err
	}
	return c.Artifacts[len(c.Artifacts)-1], nil
}

// writeOnce stores content under its digest (aside, synced, renamed). An
// existing file is checked, never overwritten.
func (b *Book) writeOnce(digest string, content []byte) error {
	p := b.artifactPath(digest)
	if old, err := readBounded(p); err == nil {
		if s := sha256.Sum256(old); hex.EncodeToString(s[:]) != digest {
			return fmt.Errorf("cases: artifact %s exists with another content: integrity broken", digest[:16])
		}
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".art-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

func readBounded(p string) ([]byte, error) {
	f, err := os.Open(p) // #nosec G304 -- a digest-named file of the data directory
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, MaxArtifactSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxArtifactSize {
		return nil, errors.New("artifact too large")
	}
	return b, nil
}

// Content reads an artifact back, verified against its digest.
func (b *Book) Content(id, artifact string) ([]monitor.Event, error) {
	b.mu.Lock()
	c, ok := b.cases[id]
	var art Artifact
	found := false
	if ok {
		for _, a := range c.Artifacts {
			if a.ID == artifact {
				art, found = a, true
			}
		}
	}
	b.mu.Unlock()
	if !ok {
		return nil, ErrUnknownCase
	}
	if !found {
		return nil, fmt.Errorf("%w: unknown artifact", ErrInvalid)
	}
	raw, err := b.checked(art)
	if err != nil {
		return nil, err
	}
	var evs []monitor.Event
	if err := json.Unmarshal(raw, &evs); err != nil {
		return nil, fmt.Errorf("cases: artifact %s unreadable", art.ID)
	}
	return evs, nil
}

// ErrIntegrity reports an artifact that no longer matches its custody
// record.
var ErrIntegrity = errors.New("cases: artifact integrity broken")

func (b *Book) checked(a Artifact) ([]byte, error) {
	raw, err := readBounded(b.artifactPath(a.Digest))
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrIntegrity, a.ID, err)
	}
	s := sha256.Sum256(raw)
	if hex.EncodeToString(s[:]) != a.Digest || int64(len(raw)) != a.Size {
		return nil, fmt.Errorf("%w: %s does not match its digest", ErrIntegrity, a.ID)
	}
	return raw, nil
}

// Verification is the result of verifying a case's artifacts.
type Verification struct {
	Case   string            `json:"case"`
	OK     int               `json:"ok"`
	Failed map[string]string `json:"failed"` // artifact -> why
}

// Verify recomputes the digest of every artifact of the case and records
// the verification (journaled first).
func (b *Book) Verify(ctx context.Context, id, who string) (Verification, error) {
	if who == "" {
		return Verification{}, fmt.Errorf("%w: who verifies is required", ErrInvalid)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	c, err := b.caseFor(id, false)
	if err != nil {
		return Verification{}, err
	}
	v := Verification{Case: id, Failed: map[string]string{}}
	for _, a := range c.Artifacts {
		if _, err := b.checked(a); err != nil {
			v.Failed[a.ID] = err.Error()
			continue
		}
		v.OK++
	}
	data := map[string]string{"ok": strconv.Itoa(v.OK), "failed": strconv.Itoa(len(v.Failed))}
	if len(c.History) >= MaxEntries {
		return v, nil // reported, not recorded: the case is full
	}
	if err := b.record(ctx, b.entry(c, id, KindVerified, who, data), data); err != nil {
		return v, err
	}
	return v, nil
}

// Get returns a case.
func (b *Book) Get(id string) (Case, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, ok := b.cases[id]
	if !ok {
		return Case{}, false
	}
	return cloneCase(c), true
}

// Summary is a case in a listing (no notes or history).
type Summary struct {
	ID        string    `json:"id"`
	Org       string    `json:"org"`
	Title     string    `json:"title"`
	Severity  string    `json:"severity"`
	Status    Status    `json:"status"`
	Owner     string    `json:"owner"`
	Opened    time.Time `json:"opened"`
	Updated   time.Time `json:"updated"`
	Alerts    int       `json:"alerts"`
	Artifacts int       `json:"artifacts"`
}

// List returns the cases of org ("" for all) with the given status (""
// for all), most recently updated first.
func (b *Book) List(org string, st Status) []Summary {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []Summary{}
	for _, id := range b.order {
		c := b.cases[id]
		if (org != "" && c.Org != org) || (st != "" && c.Status != st) {
			continue
		}
		out = append(out, Summary{ID: c.ID, Org: c.Org, Title: c.Title, Severity: c.Severity, Status: c.Status, Owner: c.Owner,
			Opened: c.Opened, Updated: c.Updated, Alerts: len(c.Alerts), Artifacts: len(c.Artifacts)})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Updated.After(out[j].Updated) })
	return out
}

func cloneCase(c *Case) Case {
	x := *c
	x.Alerts = append([]string{}, c.Alerts...)
	x.Notes = append([]Note{}, c.Notes...)
	x.Artifacts = append([]Artifact{}, c.Artifacts...)
	x.History = make([]Entry, len(c.History))
	for i, e := range c.History {
		d := make(map[string]string, len(e.Data))
		for k, v := range e.Data {
			d[k] = v
		}
		e.Data = d
		x.History[i] = e
	}
	return x
}
