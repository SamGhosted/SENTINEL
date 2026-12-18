// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package audit

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"sort"
)

// Domain-separation tags. Every hashed or signed structure starts with its own
// tag so a value valid in one context can never be replayed in another.
const (
	entryDomain      = "ghost-audit-entry-v1"
	checkpointDomain = "ghost-audit-checkpoint-v1"
)

// Canonical encoding: fixed-width big-endian integers, strings and maps
// length-prefixed, map keys sorted. It does not depend on JSON formatting.

func putU64(h hash.Hash, v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	h.Write(b[:])
}

func putString(h hash.Hash, s string) {
	putU64(h, uint64(len(s)))
	h.Write([]byte(s))
}

func putEvent(h hash.Hash, e Event) {
	t := e.Time.UTC()
	// Two's-complement reinterpretation: injective, so no two times collide.
	putU64(h, uint64(t.Unix()))       // #nosec G115 -- bijective cast
	putU64(h, uint64(t.Nanosecond())) // #nosec G115 -- 0..999999999
	putString(h, e.Actor)
	putString(h, e.Kind)
	putString(h, e.MandateID)
	putString(h, e.RequestID)
	keys := make([]string, 0, len(e.Data))
	for k := range e.Data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	putU64(h, uint64(len(keys)))
	for _, k := range keys {
		putString(h, k)
		putString(h, e.Data[k])
	}
}

// entryHash is SHA-256 over the canonical encoding of (seq, prevHash, event).
func entryHash(seq uint64, prev [32]byte, e Event) [32]byte {
	h := sha256.New()
	putString(h, entryDomain)
	putU64(h, seq)
	h.Write(prev[:])
	putEvent(h, e)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// checkpointDigest is what the Signer signs: it binds the key id, the range
// of sequence numbers and the Merkle root.
func checkpointDigest(c Checkpoint) []byte {
	h := sha256.New()
	putString(h, checkpointDomain)
	putString(h, c.KeyID)
	putU64(h, c.FirstSeq)
	putU64(h, c.LastSeq)
	h.Write(c.Root[:])
	return h.Sum(nil)
}

// Merkle tree, RFC 6962 §2.1. The leaf data of entry i is its entry hash.

func leafHash(entry [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(entry[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func nodeHash(l, r [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(l[:])
	h.Write(r[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// splitPoint is the largest power of two strictly smaller than n (n >= 2).
func splitPoint(n int) int {
	k := 1
	for k*2 < n {
		k *= 2
	}
	return k
}

// merkleRoot computes MTH over entry hashes. entries must be non-empty.
func merkleRoot(entries [][32]byte) [32]byte {
	if len(entries) == 1 {
		return leafHash(entries[0])
	}
	k := splitPoint(len(entries))
	return nodeHash(merkleRoot(entries[:k]), merkleRoot(entries[k:]))
}

// merklePath is the RFC 6962 audit path of leaf m.
func merklePath(m int, entries [][32]byte) [][32]byte {
	if len(entries) == 1 {
		return nil
	}
	k := splitPoint(len(entries))
	if m < k {
		return append(merklePath(m, entries[:k]), merkleRoot(entries[k:]))
	}
	return append(merklePath(m-k, entries[k:]), merkleRoot(entries[:k]))
}

// rootFromPath folds an audit path (RFC 9162 §2.1.3.2) and returns the root
// it implies, or false if the path has the wrong length for the tree.
func rootFromPath(leafIndex, treeSize uint64, entry [32]byte, path [][32]byte) ([32]byte, bool) {
	if leafIndex >= treeSize {
		return [32]byte{}, false
	}
	fn, sn := leafIndex, treeSize-1
	r := leafHash(entry)
	for _, p := range path {
		if sn == 0 {
			return [32]byte{}, false
		}
		if fn&1 == 1 || fn == sn {
			r = nodeHash(p, r)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = nodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return r, sn == 0
}
