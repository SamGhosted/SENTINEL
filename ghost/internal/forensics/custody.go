// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package forensics is the digital investigation of GHOST (evolution E25,
// docs/ghost/INVESTIGATION-NUMERIQUE.md): read-only collection of
// artefacts, a chain of custody after ISO/IEC 27037, a unified timeline,
// indicator and exfiltration search, and a sealed investigation file.
//
// Chain of custody: for every item, the SHA-256 digest, the time, the
// origin, the author and the tool are written to the signed audit ledger
// BEFORE the item is stored (fail closed); the item is stored encrypted
// (AES-256-GCM, Go standard library); every later access is journaled
// first. Nothing is changed on the examined machine beyond what the
// collection tool imposes, and that effect is recorded with the item.
package forensics

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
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

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

// Journal is the part of the signed ledger the locker uses.
type Journal interface {
	Append(ctx context.Context, e audit.Event) (audit.Entry, error)
}

// Item kinds.
const (
	KindArtefact = "artefact" // collected by GHOST
	KindMemory   = "memory"   // RAM capture by a declared tool (registered)
	KindDisk     = "disk"     // full disk image by specialised tools (registered)
	KindDocument = "document" // any other piece handed over
)

// Item is one piece of evidence.
type Item struct {
	ID        string `json:"id"`
	Case      string `json:"case"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`   // artefact name or file name
	Origin    string `json:"origin"` // host and path, or device
	Author    string `json:"author"` // who collected or registered it
	Tool      string `json:"tool"`   // tool and version
	Effect    string `json:"effect"` // effect of the collection on the source
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	At        string `json:"at"`
	Stored    bool   `json:"stored"`             // content held (encrypted) by GHOST
	Seal      string `json:"seal,omitempty"`     // physical seal number (disk, memory)
	Blocker   string `json:"blocker,omitempty"`  // write blocker used (disk)
	External  string `json:"external,omitempty"` // where an image is kept, when not by GHOST
	LedgerSeq uint64 `json:"ledger_seq"`         // entry that recorded the acquisition
	Parser    string `json:"parser,omitempty"`   // timeline parser of an artefact
	Note      string `json:"note,omitempty"`
}

// MaxItem bounds an item stored by GHOST (images stay outside).
const MaxItem = 512 << 20

// Locker keeps the evidence of the investigations.
type Locker struct {
	dir     string
	journal Journal
	aead    cipher.AEAD
	now     func() time.Time
	mu      sync.Mutex
	items   map[string]Item
}

var caseRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// OpenLocker opens (or creates) a locker in dir, with a 32-byte key (from
// the vault or a key file, never in Git).
func OpenLocker(dir string, key []byte, j Journal, now func() time.Time) (*Locker, error) {
	if len(key) != 32 {
		return nil, errors.New("forensics: the locker key must be 32 bytes")
	}
	if j == nil {
		return nil, errors.New("forensics: a journal is required")
	}
	if now == nil {
		now = time.Now
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dir, "items"), 0o700); err != nil {
		return nil, err
	}
	l := &Locker{dir: dir, journal: j, aead: aead, now: now, items: map[string]Item{}}
	b, err := os.ReadFile(filepath.Join(dir, "index.json")) // #nosec G304 -- case directory of the instance
	if err == nil {
		if err := json.Unmarshal(b, &l.items); err != nil {
			return nil, fmt.Errorf("forensics: index unreadable: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return l, nil
}

// NewKey makes a locker key.
func NewKey() ([]byte, error) {
	k := make([]byte, 32)
	_, err := rand.Read(k)
	return k, err
}

func (l *Locker) saveIndex() error {
	b, _ := json.MarshalIndent(l.items, "", "  ")
	tmp := filepath.Join(l.dir, "index.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(l.dir, "index.json"))
}

func (l *Locker) nextID(c string) string {
	return fmt.Sprintf("%s-E%04d", c, len(l.items)+1)
}

func (l *Locker) record(ctx context.Context, actor, kind string, it Item) (uint64, error) {
	e, err := l.journal.Append(ctx, audit.Event{Time: l.now().UTC(), Actor: actor, Kind: kind, RequestID: it.ID, Data: map[string]string{
		"item": it.ID, "case": it.Case, "kind": it.Kind, "name": it.Name, "origin": it.Origin, "tool": it.Tool, "effect": it.Effect,
		"sha256": it.SHA256, "size": strconv.FormatInt(it.Size, 10), "seal": it.Seal, "blocker": it.Blocker, "external": it.External}})
	return e.Seq, err
}

// Acquire records then stores an item collected or handed over. The
// digest is journaled before the content is kept: a journal failure keeps
// nothing.
func (l *Locker) Acquire(ctx context.Context, it Item, content []byte) (Item, error) {
	if !caseRe.MatchString(it.Case) || it.Author == "" || it.Origin == "" || it.Tool == "" || it.Name == "" {
		return Item{}, errors.New("forensics: case, name, origin, author and tool are required")
	}
	if len(content) > MaxItem {
		return Item{}, errors.New("forensics: item too large for the locker: register it as an external image")
	}
	if it.Kind == "" {
		it.Kind = KindArtefact
	}
	sum := sha256.Sum256(content)
	l.mu.Lock()
	defer l.mu.Unlock()
	it.ID, it.SHA256, it.Size, it.At, it.Stored = l.nextID(it.Case), hex.EncodeToString(sum[:]), int64(len(content)), l.now().UTC().Format(time.RFC3339Nano), true
	seq, err := l.record(ctx, it.Author, "forensics.acquire", it)
	if err != nil {
		return Item{}, fmt.Errorf("forensics: not journaled, not kept: %w", err)
	}
	it.LedgerSeq = seq
	nonce := make([]byte, l.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Item{}, err
	}
	sealed := l.aead.Seal(nonce, nonce, content, []byte(it.ID+"\x00"+it.SHA256))
	if err := os.WriteFile(l.itemPath(it.ID), sealed, 0o600); err != nil {
		return Item{}, err
	}
	l.items[it.ID] = it
	return it, l.saveIndex()
}

// Register records an acquisition made outside GHOST (a full disk image
// with a write blocker, a memory capture by a declared tool): GHOST keeps
// the digests, the operator and the seal, not the image.
func (l *Locker) Register(ctx context.Context, it Item) (Item, error) {
	if it.Kind != KindDisk && it.Kind != KindMemory && it.Kind != KindDocument {
		return Item{}, errors.New("forensics: register a disk, memory or document item")
	}
	if !caseRe.MatchString(it.Case) || it.Author == "" || it.Origin == "" || it.Tool == "" || it.Name == "" || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(it.SHA256) {
		return Item{}, errors.New("forensics: case, name, origin, author, tool and the SHA-256 of the image are required")
	}
	if it.Kind == KindDisk && it.Blocker == "" {
		return Item{}, errors.New("forensics: a disk image names the write blocker used")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	it.ID, it.At, it.Stored = l.nextID(it.Case), l.now().UTC().Format(time.RFC3339Nano), false
	seq, err := l.record(ctx, it.Author, "forensics.register", it)
	if err != nil {
		return Item{}, fmt.Errorf("forensics: not journaled, not registered: %w", err)
	}
	it.LedgerSeq = seq
	l.items[it.ID] = it
	return it, l.saveIndex()
}

func (l *Locker) itemPath(id string) string { return filepath.Join(l.dir, "items", id+".bin") }

// Read returns an item's content; the access is journaled first, with its
// reason, and the content is checked against its digest.
func (l *Locker) Read(ctx context.Context, id, who, reason string) ([]byte, error) {
	if who == "" || reason == "" {
		return nil, errors.New("forensics: an access names who and why")
	}
	l.mu.Lock()
	it, ok := l.items[id]
	l.mu.Unlock()
	if !ok || !it.Stored {
		return nil, fmt.Errorf("forensics: no stored item %q", id)
	}
	if _, err := l.journal.Append(ctx, audit.Event{Time: l.now().UTC(), Actor: who, Kind: "forensics.access", RequestID: id,
		Data: map[string]string{"item": id, "case": it.Case, "reason": reason}}); err != nil {
		return nil, fmt.Errorf("forensics: access not journaled, refused: %w", err)
	}
	return l.open(it)
}

func (l *Locker) open(it Item) ([]byte, error) {
	b, err := os.ReadFile(l.itemPath(it.ID))
	if err != nil {
		return nil, err
	}
	n := l.aead.NonceSize()
	if len(b) < n {
		return nil, errors.New("forensics: stored item truncated")
	}
	plain, err := l.aead.Open(nil, b[:n], b[n:], []byte(it.ID+"\x00"+it.SHA256))
	if err != nil {
		return nil, errors.New("forensics: stored item altered (authentication failed)")
	}
	sum := sha256.Sum256(plain)
	if hex.EncodeToString(sum[:]) != it.SHA256 {
		return nil, errors.New("forensics: content does not match its digest")
	}
	return plain, nil
}

// Items lists the items of a case ("" for all).
func (l *Locker) Items(c string) []Item {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []Item
	for _, it := range l.items {
		if c == "" || it.Case == c {
			out = append(out, it)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Check is the verification of one item against the ledger.
type Check struct {
	Item   string `json:"item"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// VerifyAgainstLedger checks every item of a case: the ledger (verified
// with its public keys) holds its acquisition with the same digest, and
// the stored content still has that digest.
func (l *Locker) VerifyAgainstLedger(ledgerDir string, keys []ed25519.PublicKey, c string) ([]Check, error) {
	recorded := map[string]string{}
	if _, err := audit.ReadVerified(ledgerDir, keys, nil, func(e audit.Entry) error {
		if e.Event.Kind == "forensics.acquire" || e.Event.Kind == "forensics.register" {
			recorded[e.Event.Data["item"]] = e.Event.Data["sha256"]
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("forensics: ledger not verified: %w", err)
	}
	var out []Check
	for _, it := range l.Items(c) {
		ch := Check{Item: it.ID}
		switch got, ok := recorded[it.ID]; {
		case !ok:
			ch.Detail = "absent du registre"
		case got != it.SHA256:
			ch.Detail = "empreinte différente de celle du registre"
		case !it.Stored:
			ch.OK, ch.Detail = true, "empreinte au registre (image conservée hors de GHOST : "+it.External+")"
		default:
			if _, err := l.open(it); err != nil {
				ch.Detail = err.Error()
			} else {
				ch.OK, ch.Detail = true, "contenu conforme à l'empreinte du registre"
			}
		}
		out = append(out, ch)
	}
	return out, nil
}

// readAllLimited reads at most n bytes.
func readAllLimited(r io.Reader, n int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, n+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > n {
		return nil, errors.New("forensics: artefact too large")
	}
	return b, nil
}
