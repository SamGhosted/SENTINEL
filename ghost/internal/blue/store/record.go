// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package store

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// record is the stored form of a monitor.Event. Every field is explicit:
// the format does not change when the event type gains a field.
type record struct {
	Seq       uint64            `json:"seq"`
	Source    string            `json:"source"`
	SourceID  string            `json:"source_event_id,omitempty"`
	Org       string            `json:"org"`
	Mandate   string            `json:"mandate"`
	Asset     string            `json:"asset"`
	Received  time.Time         `json:"received"`
	Time      time.Time         `json:"time"`
	Kind      monitor.Kind      `json:"kind"`
	Action    string            `json:"action"`
	Outcome   monitor.Outcome   `json:"outcome"`
	Host      string            `json:"host"`
	User      string            `json:"user,omitempty"`
	Process   string            `json:"process,omitempty"`
	SrcIP     string            `json:"src_ip,omitempty"`
	SrcPort   uint16            `json:"src_port,omitempty"`
	DstIP     string            `json:"dst_ip,omitempty"`
	DstPort   uint16            `json:"dst_port,omitempty"`
	Message   string            `json:"message,omitempty"`
	Truncated bool              `json:"truncated,omitempty"`
	Attrs     map[string]string `json:"attrs,omitempty"`
	Digest    string            `json:"digest"`
}

func encode(e monitor.Event) ([]byte, error) {
	r := record{
		Seq: e.Seq, Source: e.Source, SourceID: e.SourceEventID, Org: e.Org, Mandate: e.MandateID, Asset: e.AssetID,
		Received: e.Received.UTC(), Time: e.Time.UTC(), Kind: e.Kind, Action: e.Action, Outcome: e.Outcome,
		Host: e.Host, User: e.User, Process: e.Process, SrcPort: e.SrcPort, DstPort: e.DstPort,
		Message: e.Message, Truncated: e.Truncated, Attrs: e.Attrs, Digest: hex.EncodeToString(e.Digest[:]),
	}
	if e.SrcIP.IsValid() {
		r.SrcIP = e.SrcIP.String()
	}
	if e.DstIP.IsValid() {
		r.DstIP = e.DstIP.String()
	}
	return json.Marshal(r)
}

var errRecord = errors.New("store: malformed record")

// decode reads a stored record back. The chain already guarantees the bytes
// are those written; decoding is strict all the same.
func decode(b []byte) (monitor.Event, error) {
	var r record
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return monitor.Event{}, errRecord
	}
	if _, err := dec.Token(); err != io.EOF {
		return monitor.Event{}, errRecord
	}
	e := monitor.Event{
		Seq: r.Seq, Source: r.Source, SourceEventID: r.SourceID, Org: r.Org, MandateID: r.Mandate, AssetID: r.Asset,
		Received: r.Received.UTC(), Time: r.Time.UTC(), Kind: r.Kind, Action: r.Action, Outcome: r.Outcome,
		Host: r.Host, User: r.User, Process: r.Process, SrcPort: r.SrcPort, DstPort: r.DstPort,
		Message: r.Message, Truncated: r.Truncated, Attrs: r.Attrs,
	}
	if len(e.Attrs) == 0 {
		e.Attrs = nil // "attrs": {} and no attributes are the same event
	}
	var err error
	if r.SrcIP != "" {
		if e.SrcIP, err = netip.ParseAddr(r.SrcIP); err != nil {
			return monitor.Event{}, errRecord
		}
	}
	if r.DstIP != "" {
		if e.DstIP, err = netip.ParseAddr(r.DstIP); err != nil {
			return monitor.Event{}, errRecord
		}
	}
	d, err := hex.DecodeString(r.Digest)
	if err != nil || len(d) != 32 || r.Seq == 0 || r.Org == "" {
		return monitor.Event{}, errRecord
	}
	copy(e.Digest[:], d)
	return e, nil
}
