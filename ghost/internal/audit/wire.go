package audit

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// On-disk and proof formats. Hashes are lowercase hex, signatures base64.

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

// UnmarshalJSON implements json.Unmarshaler.
func (p *InclusionProof) UnmarshalJSON(b []byte) error {
	var w proofWire
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	p.Entry, p.Checkpoint = w.Entry.entry(), w.Checkpoint.checkpoint()
	p.Path = make([][32]byte, len(w.Path))
	for i, h := range w.Path {
		p.Path[i] = h
	}
	return nil
}
