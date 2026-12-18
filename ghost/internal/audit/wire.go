// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package audit

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// On-disk and proof formats. Hashes are lowercase hex, signatures base64.

// MaxLineSize bounds one encoded entry or checkpoint line (newline included).
// Append refuses larger events and readers refuse larger lines, so a hostile
// ledger cannot exhaust a verifier's memory with one giant line.
const MaxLineSize = 1 << 20

// maxProofSize bounds an encoded inclusion proof: one entry, one checkpoint
// and at most 64 path hashes.
const maxProofSize = MaxLineSize + 16<<10

// decodeStrict decodes one JSON value into v and requires data to be
// byte-identical to what we would write. This rejects every ambiguous form
// encoding/json would otherwise accept: duplicate or case-folded keys,
// unknown fields, alternative escapes, invalid UTF-8, trailing data. Without
// it two parsers could disagree on what a signed entry says.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	again, err := json.Marshal(v)
	if err != nil || !bytes.Equal(again, data) {
		return errors.New("non-canonical encoding")
	}
	return nil
}

type hexHash [32]byte

func (h hexHash) MarshalText() ([]byte, error) {
	return []byte(hex.EncodeToString(h[:])), nil
}

func (h *hexHash) UnmarshalText(b []byte) error {
	if len(b) != 64 {
		return fmt.Errorf("hash must be 64 hex characters, got %d", len(b))
	}
	_, err := hex.Decode(h[:], b)
	return err
}

type entryWire struct {
	Seq      uint64  `json:"seq"`
	PrevHash hexHash `json:"prev_hash"`
	Event    Event   `json:"event"`
	Hash     hexHash `json:"hash"`
}

func (e Entry) wire() entryWire {
	return entryWire{e.Seq, e.PrevHash, e.Event, e.Hash}
}

func (w entryWire) entry() Entry {
	return Entry{Seq: w.Seq, PrevHash: w.PrevHash, Event: w.Event, Hash: w.Hash}
}

type checkpointWire struct {
	FirstSeq  uint64  `json:"first_seq"`
	LastSeq   uint64  `json:"last_seq"`
	Root      hexHash `json:"root"`
	KeyID     string  `json:"key_id"`
	Signature []byte  `json:"signature"`
}

func (c Checkpoint) wire() checkpointWire {
	return checkpointWire{c.FirstSeq, c.LastSeq, c.Root, c.KeyID, c.Signature}
}

func (w checkpointWire) checkpoint() Checkpoint {
	return Checkpoint{FirstSeq: w.FirstSeq, LastSeq: w.LastSeq, Root: w.Root, KeyID: w.KeyID, Signature: w.Signature}
}

// InclusionProof proves that Entry is covered by a signed checkpoint without
// revealing any other entry (§6.2). It is self-contained and JSON-encodable.
type InclusionProof struct {
	Entry      Entry
	Checkpoint Checkpoint
	Path       [][32]byte // RFC 6962 audit path
}

type proofWire struct {
	Entry      entryWire      `json:"entry"`
	Checkpoint checkpointWire `json:"checkpoint"`
	Path       []hexHash      `json:"path"`
}

// MarshalJSON implements json.Marshaler.
func (p InclusionProof) MarshalJSON() ([]byte, error) {
	w := proofWire{Entry: p.Entry.wire(), Checkpoint: p.Checkpoint.wire(), Path: make([]hexHash, len(p.Path))}
	for i, h := range p.Path {
		w.Path[i] = h
	}
	return json.Marshal(w)
}

// UnmarshalJSON implements json.Unmarshaler. Insignificant whitespace is
// accepted; anything else must be exactly the canonical encoding, so that a
// human reading the proof with another JSON parser sees the very event that
// was verified. Errors wrap ErrInvalid.
func (p *InclusionProof) UnmarshalJSON(b []byte) error {
	if len(b) > maxProofSize {
		return invalidf("proof larger than %d bytes", maxProofSize)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, b); err != nil {
		return invalidf("proof: %v", err)
	}
	var w proofWire
	if err := decodeStrict(compact.Bytes(), &w); err != nil {
		return invalidf("proof: %v", err)
	}
	if err := checkStoredEvent(w.Entry.Event); err != nil {
		return invalidf("proof: %v", err)
	}
	p.Entry, p.Checkpoint = w.Entry.entry(), w.Checkpoint.checkpoint()
	p.Path = make([][32]byte, len(w.Path))
	for i, h := range w.Path {
		p.Path[i] = h
	}
	return nil
}

// MarshalJSON implements json.Marshaler with the on-disk checkpoint format,
// which is also the format of anchored copies (see VerifyAnchored).
func (c Checkpoint) MarshalJSON() ([]byte, error) { return json.Marshal(c.wire()) }

// UnmarshalJSON implements json.Unmarshaler; it only accepts the canonical
// encoding (whitespace aside). Errors wrap ErrInvalid.
func (c *Checkpoint) UnmarshalJSON(b []byte) error {
	var compact bytes.Buffer
	if err := json.Compact(&compact, b); err != nil {
		return invalidf("checkpoint: %v", err)
	}
	var w checkpointWire
	if err := decodeStrict(compact.Bytes(), &w); err != nil {
		return invalidf("checkpoint: %v", err)
	}
	*c = w.checkpoint()
	return nil
}

// MarshalJSON implements json.Marshaler with the on-disk entry format.
func (e Entry) MarshalJSON() ([]byte, error) { return json.Marshal(e.wire()) }

// UnmarshalJSON implements json.Unmarshaler; it only accepts the canonical
// encoding (whitespace aside) and does not check the hash: use VerifyInclusion
// or Verify for that. Errors wrap ErrInvalid.
func (e *Entry) UnmarshalJSON(b []byte) error {
	var compact bytes.Buffer
	if err := json.Compact(&compact, b); err != nil {
		return invalidf("entry: %v", err)
	}
	var w entryWire
	if err := decodeStrict(compact.Bytes(), &w); err != nil {
		return invalidf("entry: %v", err)
	}
	if err := checkStoredEvent(w.Event); err != nil {
		return invalidf("entry: %v", err)
	}
	*e = w.entry()
	return nil
}
