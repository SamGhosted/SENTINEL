// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package threatintel is GHOST's threat intelligence engine (audit AUD-06,
// docs/ghost/VEILLE-MENACES.md). It turns public sources into a signed,
// versioned knowledge pack that every installation verifies before use,
// then matches the pack against a client's inventory:
//
//   - collect (network, out of band): CISA KEV, FIRST EPSS, NVD per
//     product (and OSV through internal/cvefeed);
//   - pack: one ghost.intel.v1 document, Ed25519-signed, naming its sources,
//     their dates and its previous version;
//   - match (offline): which weaknesses concern which asset, prioritized
//     (internal/vulnprio), what is new since the previous pack, a plain
//     explanation, and proposals — a non-intrusive Red check, Blue rules to
//     watch — that a human decides on. Nothing is ever applied by itself.
//
// Every fact carries its source. Free text from a source (an NVD
// description) is quoted, bounded, never rewritten and never interpreted.
package threatintel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"sort"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/vuln"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vulnprio"
)

// PackFormat identifies a knowledge pack.
const PackFormat = "ghost.intel.v1"

// MaxPackBytes bounds a pack file.
const MaxPackBytes = 64 << 20

// Source records where a part of the pack comes from.
type Source struct {
	Name    string    `json:"name"`
	URL     string    `json:"url"`
	Fetched time.Time `json:"fetched"`
	Version string    `json:"version,omitempty"` // the publisher's version or date
	Count   int       `json:"count"`
	SHA256  string    `json:"sha256"` // of what was downloaded
}

// KEVItem is one Known Exploited Vulnerability.
type KEVItem struct {
	Added      string `json:"added"`
	Due        string `json:"due,omitempty"`
	Ransomware bool   `json:"ransomware,omitempty"`
}

// EPSSItem is one EPSS score.
type EPSSItem struct {
	P   float64 `json:"p"`
	Pct float64 `json:"pct"`
}

// Pack is the knowledge pack.
type Pack struct {
	Format   string    `json:"format"`
	Version  string    `json:"version"` // UTC, sortable: 20261122T150000Z
	Previous string    `json:"previous,omitempty"`
	Created  time.Time `json:"created"`
	Sources  []Source  `json:"sources"`
	// CVEData is the offline correlation data set (ghost.cvedata.v1).
	CVEData vuln.Dataset `json:"cvedata"`
	// Summaries of the CVEs in CVEData (NVD), for the reports.
	Summaries map[string]Summary `json:"summaries,omitempty"`
	// KEV and EPSS, restricted to the CVEs of CVEData and of KEV itself.
	KEVVersion  string              `json:"kev_version,omitempty"`
	KEVReleased time.Time           `json:"kev_released,omitempty"`
	KEV         map[string]KEVItem  `json:"kev,omitempty"`
	EPSSModel   string              `json:"epss_model,omitempty"`
	EPSSDate    time.Time           `json:"epss_date,omitempty"`
	EPSS        map[string]EPSSItem `json:"epss,omitempty"`
	// Uncovered lists inventory products no source covers (not "safe":
	// unknown).
	Uncovered []string `json:"uncovered,omitempty"`
	// RetiredAlgorithms brings retirement dates forward (P9 B8): applied
	// with pqsig.Tighten once the pack verifies, never moved later.
	RetiredAlgorithms map[string]time.Time `json:"retired_algorithms,omitempty"`
	Signature         *Sig                 `json:"signature,omitempty"`
}

// Sig is the detached-in-document signature.
type Sig struct {
	KeyID string `json:"key_id"`
	Value string `json:"value"` // base64 Ed25519 over SigningBytes
}

// Inputs builds a pack.
type Inputs struct {
	Now      time.Time
	Previous *Pack
	Sources  []Source
	Entries  []vuln.Entry
	Summ     map[string]Summary
	KEV      *vulnprio.KEV
	EPSS     *vulnprio.EPSS
	Uncov    []string
}

// Build assembles a pack: entries deduplicated (id and product), KEV kept
// whole, EPSS restricted to the CVEs that matter. The result is validated
// like any pack read from disk.
func Build(in Inputs) (Pack, error) {
	now := in.Now.UTC().Truncate(time.Second)
	p := Pack{Format: PackFormat, Version: now.Format("20060102T150405Z"), Created: now, Sources: in.Sources,
		CVEData: vuln.Dataset{Format: vuln.DataFormat}, Summaries: map[string]Summary{}, KEV: map[string]KEVItem{},
		EPSS: map[string]EPSSItem{}}
	if in.Previous != nil {
		p.Previous = in.Previous.Version
	}
	seen := map[string]bool{}
	for _, e := range in.Entries {
		k := e.ID + "\x00" + e.Product
		if seen[k] {
			continue
		}
		seen[k] = true
		p.CVEData.Entries = append(p.CVEData.Entries, e)
		if s, ok := in.Summ[e.ID]; ok {
			p.Summaries[e.ID] = s
		}
	}
	sort.Slice(p.CVEData.Entries, func(i, j int) bool {
		a, b := p.CVEData.Entries[i], p.CVEData.Entries[j]
		if a.Product != b.Product {
			return a.Product < b.Product
		}
		return a.ID < b.ID
	})
	want := map[string]bool{}
	for _, e := range p.CVEData.Entries {
		want[e.ID] = true
	}
	if in.KEV != nil {
		p.KEVVersion, p.KEVReleased = in.KEV.Version, in.KEV.Released.UTC()
		for id, k := range in.KEV.Entries {
			it := KEVItem{Added: k.DateAdded.Format("2006-01-02"), Ransomware: k.Ransomware}
			if !k.DueDate.IsZero() {
				it.Due = k.DueDate.Format("2006-01-02")
			}
			p.KEV[id] = it
			want[id] = true
		}
	}
	if in.EPSS != nil {
		p.EPSSModel, p.EPSSDate = in.EPSS.Model, in.EPSS.ScoreDate.UTC()
		for id := range want {
			if s, ok := in.EPSS.Scores[id]; ok {
				p.EPSS[id] = EPSSItem{P: s.Probability, Pct: s.Percentile}
			}
		}
	}
	p.Uncovered = append([]string(nil), in.Uncov...)
	sort.Strings(p.Uncovered)
	if len(p.CVEData.Entries) == 0 && len(p.KEV) == 0 {
		return Pack{}, errors.New("threatintel: nothing to pack (no CVE entry and no KEV)")
	}
	if err := p.validate(); err != nil {
		return Pack{}, err
	}
	// Only classical algorithms can be retired by a pack: retiring the
	// hybrid one would stop every verification (an availability risk a
	// release, not a data update, must decide).
	for alg := range p.RetiredAlgorithms {
		if alg != pqsig.AlgEd25519 {
			return Pack{}, fmt.Errorf("threatintel: pack retires %q: only %s can be retired by a pack", alg, pqsig.AlgEd25519)
		}
	}
	pqsig.Tighten(p.RetiredAlgorithms)
	return p, nil
}

func (p Pack) validate() error {
	if p.Format != PackFormat {
		return fmt.Errorf("threatintel: not a %s pack", PackFormat)
	}
	if _, err := time.Parse("20060102T150405Z", p.Version); err != nil {
		return errors.New("threatintel: invalid pack version")
	}
	if len(p.CVEData.Entries) > 0 {
		raw, _ := json.Marshal(p.CVEData)
		if _, err := vuln.ParseDataset(raw); err != nil {
			return fmt.Errorf("threatintel: pack data set: %w", err)
		}
	}
	return nil
}

// SigningBytes is what is signed: the pack without its signature, with a
// domain prefix so that the key cannot be used to sign anything else.
func (p Pack) SigningBytes() []byte {
	p.Signature = nil
	b, _ := json.Marshal(p)
	return append([]byte("ghost/intel-pack/v1\x00"), b...)
}

// Sign signs the pack.
func (p *Pack) Sign(keyID string, priv ed25519.PrivateKey) {
	p.Signature = &Sig{KeyID: keyID, Value: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, p.SigningBytes()))}
}

// PackContext separates hybrid pack signatures from other uses of a key.
const PackContext = "ghost.intel-pack.v1"

// SignHybrid signs the pack post-quantum (Ed25519 + ML-DSA-65); the key id
// is the hybrid key's.
func (p *Pack) SignHybrid(k *pqsig.PrivateKey) error {
	p.Signature = nil
	sig, err := k.Sign(PackContext, p.SigningBytes())
	if err != nil {
		return err
	}
	p.Signature = &Sig{KeyID: k.Public().KeyID(), Value: base64.StdEncoding.EncodeToString(sig)}
	return nil
}

// SignHybridAs signs the pack post-quantum under the operator's key id.
func (p *Pack) SignHybridAs(keyID string, k *pqsig.PrivateKey) error {
	if err := p.SignHybrid(k); err != nil {
		return err
	}
	p.Signature.KeyID = keyID
	return nil
}

// Trusted is the set of pack signing keys an installation accepts
// (key id → public key), kept outside the pack.
type Trusted map[string]ed25519.PublicKey

// ParseTrusted reads {"keys":[{"key_id","public_key"}]} (base64 keys).
func ParseTrusted(raw []byte) (Trusted, error) {
	var f struct {
		Keys []struct {
			KeyID     string `json:"key_id"`
			PublicKey string `json:"public_key"`
		} `json:"keys"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("threatintel: trust file: %w", err)
	}
	t := Trusted{}
	for _, k := range f.Keys {
		pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil || !pqsig.ValidPublicKey(pub) || k.KeyID == "" {
			return nil, fmt.Errorf("threatintel: trust file: invalid key %q", k.KeyID)
		}
		t[k.KeyID] = pub
	}
	if len(t) == 0 {
		return nil, errors.New("threatintel: trust file has no key")
	}
	return t, nil
}

// ErrUntrusted refuses a pack whose signature does not verify.
var ErrUntrusted = errors.New("threatintel: the pack signature does not verify against a trusted key")

// Open parses a pack and verifies it: signature by a trusted key, format,
// data set. An unsigned or altered pack is refused (fail closed).
func Open(raw []byte, trusted Trusted) (Pack, error) {
	if len(raw) == 0 || len(raw) > MaxPackBytes {
		return Pack{}, errors.New("threatintel: pack empty or too large")
	}
	var p Pack
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Pack{}, fmt.Errorf("threatintel: pack: %w", err)
	}
	if p.Signature == nil {
		return Pack{}, ErrUntrusted
	}
	pub, ok := trusted[p.Signature.KeyID]
	sig, err := base64.StdEncoding.DecodeString(p.Signature.Value)
	if !ok || err != nil || !pqsig.VerifyAny(pub, PackContext, p.SigningBytes(), sig) {
		return Pack{}, ErrUntrusted
	}
	if err := p.validate(); err != nil {
		return Pack{}, err
	}
	// Only classical algorithms can be retired by a pack: retiring the
	// hybrid one would stop every verification (an availability risk a
	// release, not a data update, must decide).
	for alg := range p.RetiredAlgorithms {
		if alg != pqsig.AlgEd25519 {
			return Pack{}, fmt.Errorf("threatintel: pack retires %q: only %s can be retired by a pack", alg, pqsig.AlgEd25519)
		}
	}
	pqsig.Tighten(p.RetiredAlgorithms)
	return p, nil
}

// Digest identifies a pack (hex SHA-256 of its signed bytes).
func (p Pack) Digest() string {
	s := sha256.Sum256(p.SigningBytes())
	return hex.EncodeToString(s[:])
}

// KEVOf and EPSSOf rebuild the vulnprio inputs from the pack.
func (p Pack) KEVOf() *vulnprio.KEV {
	if p.KEV == nil || p.KEVReleased.IsZero() {
		return nil
	}
	k := &vulnprio.KEV{Version: p.KEVVersion, Released: p.KEVReleased, Entries: map[string]vulnprio.KEVEntry{}}
	for id, it := range p.KEV {
		e := vulnprio.KEVEntry{Ransomware: it.Ransomware}
		e.DateAdded, _ = time.Parse("2006-01-02", it.Added)
		e.DueDate, _ = time.Parse("2006-01-02", it.Due)
		k.Entries[id] = e
	}
	return k
}

func (p Pack) EPSSOf() *vulnprio.EPSS {
	if p.EPSS == nil || p.EPSSDate.IsZero() {
		return nil
	}
	e := &vulnprio.EPSS{Model: p.EPSSModel, ScoreDate: p.EPSSDate, Scores: map[string]vulnprio.EPSSScore{}}
	for id, s := range p.EPSS {
		e.Scores[id] = vulnprio.EPSSScore{Probability: s.P, Percentile: s.Pct}
	}
	return e
}

// NewSince lists the CVEs of p that prev did not have: newly added to KEV,
// and new correlation entries. Sorted.
func NewSince(p Pack, prev *Pack) (kev, entries []string) {
	if prev == nil {
		return nil, nil
	}
	for id := range p.KEV {
		if _, ok := prev.KEV[id]; !ok {
			kev = append(kev, id)
		}
	}
	old := map[string]bool{}
	for _, e := range prev.CVEData.Entries {
		old[e.ID] = true
	}
	seen := map[string]bool{}
	for _, e := range p.CVEData.Entries {
		if !old[e.ID] && !seen[e.ID] {
			seen[e.ID] = true
			entries = append(entries, e.ID)
		}
	}
	sort.Strings(kev)
	sort.Strings(entries)
	return kev, entries
}
