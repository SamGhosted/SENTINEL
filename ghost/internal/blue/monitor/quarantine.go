// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package monitor

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"
	"unicode/utf8"
)

// Quarantine of refused records (§4.2 of the November 2026 report): an
// operator can see why a source's records are refused, without the
// collector keeping anything it must not keep.
//
//   - Records refused for their form (malformed, bad field…) are kept with
//     an escaped excerpt of at most QuarantineExcerpt bytes, so the sender's
//     configuration can be fixed.
//   - Records about a host outside the mandate (out of scope, excluded) are
//     kept as a digest and a size only: their content is outside the
//     authorization and is never stored.
//   - Floods (over the budget) and replays (duplicates) are not kept: they
//     carry nothing new and must cost nothing.
//
// The quarantine lives in memory, bounded per source (oldest first out),
// and is updated only once the batch is journaled, like every counter.
const (
	DefaultQuarantineSize = 64
	MaxQuarantineSize     = 1024
	QuarantineExcerpt     = 256
)

// Quarantined is one refused record.
type Quarantined struct {
	At      time.Time `json:"at"`
	Reason  Reason    `json:"reason"`
	Digest  string    `json:"digest"` // SHA-256 of the raw record
	Size    int       `json:"size"`
	Excerpt string    `json:"excerpt,omitempty"` // Go-quoted, form refusals only
}

// QuarantineView is the quarantine of one source.
type QuarantineView struct {
	Source  string        `json:"source"`
	Org     string        `json:"org"`
	Mandate string        `json:"mandate"`
	Records []Quarantined `json:"records"` // oldest first
}

// quarantined builds the entry of a refused record, or false if the reason
// is not kept.
func quarantined(raw []byte, why Reason, at time.Time) (Quarantined, bool) {
	switch why {
	case ReasonRateLimited, ReasonDuplicate:
		return Quarantined{}, false
	}
	sum := sha256.Sum256(raw)
	q := Quarantined{At: at, Reason: why, Digest: hex.EncodeToString(sum[:]), Size: len(raw)}
	if why == ReasonOutOfScope || why == ReasonExcluded {
		return q, true
	}
	ex := raw
	if len(ex) > QuarantineExcerpt {
		ex = ex[:QuarantineExcerpt]
		// Do not cut a valid UTF-8 sequence in the middle.
		for i := 0; i < utf8.UTFMax && len(ex) > 0 && !utf8.Valid(ex) && utf8.Valid(raw); i++ {
			ex = ex[:len(ex)-1]
		}
	}
	// Quoting escapes control, bidirectional and invalid bytes: the excerpt
	// can be shown in a terminal or a page as is.
	q.Excerpt = strconv.QuoteToASCII(string(ex))
	return q, true
}

// keep appends entries to the source's ring.
func (s *sourceState) keep(entries []Quarantined, size int) {
	for _, q := range entries {
		if len(s.quarantine) < size {
			s.quarantine = append(s.quarantine, q)
			continue
		}
		copy(s.quarantine, s.quarantine[1:])
		s.quarantine[len(s.quarantine)-1] = q
	}
}

// Quarantine returns a copy of one source's refused records, or false if
// the source is not declared.
func (c *Collector) Quarantine(sourceID string) (QuarantineView, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	src, ok := c.sources[sourceID]
	if !ok {
		return QuarantineView{}, false
	}
	return QuarantineView{
		Source: sourceID, Org: src.spec.Org, Mandate: src.spec.MandateID,
		Records: append([]Quarantined{}, src.quarantine...),
	}, true
}
