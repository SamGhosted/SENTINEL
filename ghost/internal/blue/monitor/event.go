// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package monitor

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Kind is the category of an event.
type Kind string

const (
	KindAuth    Kind = "auth"    // authentication, session, privilege use
	KindProcess Kind = "process" // process start or end
	KindNetwork Kind = "network" // connection, flow, DNS query
	KindFile    Kind = "file"    // file access or change
	KindConfig  Kind = "config"  // configuration or account change
	KindSystem  Kind = "system"  // service, boot, agent health
	KindOther   Kind = "other"
)

func validKind(k Kind) bool {
	switch k {
	case KindAuth, KindProcess, KindNetwork, KindFile, KindConfig, KindSystem, KindOther:
		return true
	}
	return false
}

// Outcome is what the source says happened.
type Outcome string

const (
	OutcomeSuccess Outcome = "success"
	OutcomeFailure Outcome = "failure"
	OutcomeUnknown Outcome = "unknown"
)

// Event is a validated, normalized security event. It is immutable once
// built: sinks share it and must not modify it (Attrs included).
type Event struct {
	Seq           uint64 // assigned by the collector, strictly increasing
	Source        string // declared source that delivered it
	SourceEventID string // the source's own identifier, if any
	Org           string // organization of the source
	MandateID     string // mandate the source is bound to
	AssetID       string // asset the host was attributed to

	// Received is the GHOST clock when the record was accepted. Windows and
	// ordering use it. Time is what the source claims, kept for the
	// investigation and bounded around Received (Limits).
	Received time.Time
	Time     time.Time

	Kind    Kind
	Action  string
	Outcome Outcome

	Host    string // normalized identifier of the monitored host
	User    string
	Process string
	SrcIP   netip.Addr // zero when absent
	SrcPort uint16
	DstIP   netip.Addr
	DstPort uint16

	Message   string // cleaned free text, possibly truncated
	Truncated bool   // Message was cut at Limits.MaxMessage
	Attrs     map[string]string

	// Digest is the SHA-256 of the raw record, linking the event to what the
	// source sent without keeping it.
	Digest [32]byte
}

// Limits bound what a record may contain. Zero fields take the defaults.
type Limits struct {
	MaxRecordBytes int           // whole record (default 16 KiB)
	MaxField       int           // user, process, attribute value, in bytes (default 256)
	MaxMessage     int           // message, in bytes (default 2048); longer is cut
	MaxAttrs       int           // attributes per record (default 32)
	MaxAge         time.Duration // claimed time at most this old (default 24 h)
	MaxFuture      time.Duration // claimed time at most this far ahead (default 5 min)
}

// Default limits.
const (
	DefaultMaxRecordBytes = 16 << 10
	DefaultMaxField       = 256
	DefaultMaxMessage     = 2048
	DefaultMaxAttrs       = 32
	DefaultMaxAge         = 24 * time.Hour
	DefaultMaxFuture      = 5 * time.Minute

	// Ceilings an administrator cannot exceed.
	MaxRecordBytesCeiling = 256 << 10
	MaxAgeCeiling         = 7 * 24 * time.Hour
	MaxFutureCeiling      = time.Hour
)

// WithDefaults returns l with every zero field set to its default.
func (l Limits) WithDefaults() Limits {
	if l.MaxRecordBytes == 0 {
		l.MaxRecordBytes = DefaultMaxRecordBytes
	}
	if l.MaxField == 0 {
		l.MaxField = DefaultMaxField
	}
	if l.MaxMessage == 0 {
		l.MaxMessage = DefaultMaxMessage
	}
	if l.MaxAttrs == 0 {
		l.MaxAttrs = DefaultMaxAttrs
	}
	if l.MaxAge == 0 {
		l.MaxAge = DefaultMaxAge
	}
	if l.MaxFuture == 0 {
		l.MaxFuture = DefaultMaxFuture
	}
	return l
}

// Validate refuses negative values and values above the ceilings.
func (l Limits) Validate() error {
	switch {
	case l.MaxRecordBytes < 0 || l.MaxRecordBytes > MaxRecordBytesCeiling:
		return fmt.Errorf("monitor: record size must be between 1 and %d bytes", MaxRecordBytesCeiling)
	case l.MaxField < 0 || l.MaxField > 4096:
		return errors.New("monitor: field size must be between 1 and 4096 bytes")
	case l.MaxMessage < 0 || l.MaxMessage > 64<<10:
		return errors.New("monitor: message size must be between 1 and 65536 bytes")
	case l.MaxAttrs < 0 || l.MaxAttrs > 256:
		return errors.New("monitor: attributes per record must be between 1 and 256")
	case l.MaxAge < 0 || l.MaxAge > MaxAgeCeiling:
		return fmt.Errorf("monitor: maximum event age must be at most %v", MaxAgeCeiling)
	case l.MaxFuture < 0 || l.MaxFuture > MaxFutureCeiling:
		return fmt.Errorf("monitor: maximum clock skew must be at most %v", MaxFutureCeiling)
	}
	return nil
}

// Reason says why a record was refused. Reasons are fixed strings: they are
// counted and journaled, never built from the record.
type Reason string

const (
	ReasonTooLarge     Reason = "too_large"
	ReasonInvalidUTF8  Reason = "invalid_utf8"
	ReasonMalformed    Reason = "malformed"
	ReasonDuplicateKey Reason = "duplicate_key"
	ReasonBadID        Reason = "bad_id"
	ReasonBadTime      Reason = "bad_time"
	ReasonTimeRange    Reason = "time_out_of_range"
	ReasonBadKind      Reason = "bad_kind"
	ReasonBadAction    Reason = "bad_action"
	ReasonBadOutcome   Reason = "bad_outcome"
	ReasonBadHost      Reason = "bad_host"
	ReasonBadText      Reason = "bad_text" // control or bidirectional characters in a field
	ReasonFieldTooLong Reason = "field_too_long"
	ReasonBadAddress   Reason = "bad_address"
	ReasonBadPort      Reason = "bad_port"
	ReasonTooManyAttrs Reason = "too_many_attrs"
	ReasonBadAttrKey   Reason = "bad_attr_key"
	ReasonOutOfScope   Reason = "out_of_scope" // host is not an asset of the mandate
	ReasonExcluded     Reason = "excluded"     // host is excluded by the mandate
	ReasonDuplicate    Reason = "duplicate"    // same source event ID seen recently
	ReasonRateLimited  Reason = "rate_limited" // over the source's budget
)

// RecordError is the refusal of one record.
type RecordError struct{ Reason Reason }

func (e *RecordError) Error() string { return "monitor: record refused: " + string(e.Reason) }

func refuse(r Reason) error { return &RecordError{Reason: r} }

// ReasonOf returns the reason of a refusal, or "" if err is not one.
func ReasonOf(err error) Reason {
	var re *RecordError
	if errors.As(err, &re) {
		return re.Reason
	}
	return ""
}

// wireEvent is the GHOST normalized event format, version 1 (one JSON object
// per record). Adapters for other formats convert into it.
type wireEvent struct {
	ID      string            `json:"id"`
	Time    string            `json:"time"`
	Kind    string            `json:"kind"`
	Action  string            `json:"action"`
	Outcome string            `json:"outcome"`
	Host    string            `json:"host"`
	User    string            `json:"user"`
	Process string            `json:"process"`
	SrcIP   string            `json:"src_ip"`
	SrcPort *int              `json:"src_port"`
	DstIP   string            `json:"dst_ip"`
	DstPort *int              `json:"dst_port"`
	Message string            `json:"message"`
	Attrs   map[string]string `json:"attrs"`
}

// wireKeys are the exact keys of the format. encoding/json matches field
// names case-insensitively, with Unicode folding ("HOST", "ho\u017ft"), so
// a key that is not exactly one of these is refused before decoding.
var wireKeys = map[string]bool{
	"id": true, "time": true, "kind": true, "action": true, "outcome": true, "host": true,
	"user": true, "process": true, "src_ip": true, "src_port": true, "dst_ip": true, "dst_port": true,
	"message": true, "attrs": true,
}

var (
	tokenRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	idRE    = regexp.MustCompile(`^[\x21-\x7e]{1,128}$`)
)

// Decode validates one raw record and builds its event, received at the
// GHOST time received. Scope, rate and duplicates are the collector's
// business: Decode only checks the record itself. lim must have its
// defaults applied.
func Decode(raw []byte, received time.Time, lim Limits) (Event, error) {
	if len(raw) > lim.MaxRecordBytes {
		return Event{}, refuse(ReasonTooLarge)
	}
	// encoding/json silently replaces invalid UTF-8: check the bytes first.
	if !utf8.Valid(raw) {
		return Event{}, refuse(ReasonInvalidUTF8)
	}
	if err := checkKeys(raw); err != nil {
		return Event{}, err
	}
	var w wireEvent
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil {
		return Event{}, refuse(ReasonMalformed)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Event{}, refuse(ReasonMalformed)
	}

	ev := Event{Received: received, Digest: sha256.Sum256(raw)}
	if w.ID != "" && !idRE.MatchString(w.ID) {
		return Event{}, refuse(ReasonBadID)
	}
	ev.SourceEventID = w.ID

	t, err := time.Parse(time.RFC3339Nano, w.Time)
	if err != nil {
		return Event{}, refuse(ReasonBadTime)
	}
	t = t.UTC()
	if t.Before(received.Add(-lim.MaxAge)) || t.After(received.Add(lim.MaxFuture)) {
		return Event{}, refuse(ReasonTimeRange)
	}
	ev.Time = t

	if ev.Kind = Kind(w.Kind); !validKind(ev.Kind) {
		return Event{}, refuse(ReasonBadKind)
	}
	if !tokenRE.MatchString(w.Action) {
		return Event{}, refuse(ReasonBadAction)
	}
	ev.Action = w.Action
	switch o := Outcome(w.Outcome); o {
	case "":
		ev.Outcome = OutcomeUnknown
	case OutcomeSuccess, OutcomeFailure, OutcomeUnknown:
		ev.Outcome = o
	default:
		return Event{}, refuse(ReasonBadOutcome)
	}

	host, err := policy.NormalizeTarget(w.Host)
	if err != nil || strings.Contains(host, "/") {
		return Event{}, refuse(ReasonBadHost)
	}
	ev.Host = host

	if ev.User, err = checkText(w.User, lim.MaxField); err != nil {
		return Event{}, err
	}
	if ev.Process, err = checkText(w.Process, lim.MaxField); err != nil {
		return Event{}, err
	}
	if ev.SrcIP, err = parseAddr(w.SrcIP); err != nil {
		return Event{}, err
	}
	if ev.DstIP, err = parseAddr(w.DstIP); err != nil {
		return Event{}, err
	}
	if ev.SrcPort, err = parsePort(w.SrcPort); err != nil {
		return Event{}, err
	}
	if ev.DstPort, err = parsePort(w.DstPort); err != nil {
		return Event{}, err
	}
	ev.Message, ev.Truncated = cleanMessage(w.Message, lim.MaxMessage)

	if len(w.Attrs) > lim.MaxAttrs {
		return Event{}, refuse(ReasonTooManyAttrs)
	}
	if len(w.Attrs) > 0 {
		// Sorted keys: with several faults, the reason never depends on
		// the map order.
		keys := make([]string, 0, len(w.Attrs))
		for k := range w.Attrs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		ev.Attrs = make(map[string]string, len(w.Attrs))
		for _, k := range keys {
			if !tokenRE.MatchString(k) {
				return Event{}, refuse(ReasonBadAttrKey)
			}
			if ev.Attrs[k], err = checkText(w.Attrs[k], lim.MaxField); err != nil {
				return Event{}, err
			}
		}
	}
	return ev, nil
}

// checkKeys refuses a record whose top-level object, or attrs object, repeats
// a key, or whose top-level object has a key that is not exactly one of the
// format: encoding/json keeps the last of repeated keys and folds the case of
// field names, and two readers of the same record must never see two
// different events.
func checkKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return refuse(ReasonMalformed)
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return refuse(ReasonMalformed)
		}
		k, ok := t.(string)
		if !ok {
			return refuse(ReasonMalformed)
		}
		if seen[k] {
			return refuse(ReasonDuplicateKey)
		}
		seen[k] = true
		if !wireKeys[k] {
			return refuse(ReasonMalformed)
		}
		if k == "attrs" {
			if err := checkAttrKeys(dec); err != nil {
				return err
			}
			continue
		}
		// Any other value is skipped here and type-checked by the decoder.
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return refuse(ReasonMalformed)
		}
	}
	return nil
}

func checkAttrKeys(dec *json.Decoder) error {
	t, err := dec.Token()
	if err != nil {
		return refuse(ReasonMalformed)
	}
	if t == nil { // "attrs": null
		return nil
	}
	if t != json.Delim('{') {
		return refuse(ReasonMalformed)
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return refuse(ReasonMalformed)
		}
		k, ok := t.(string)
		if !ok {
			return refuse(ReasonMalformed)
		}
		if seen[k] {
			return refuse(ReasonDuplicateKey)
		}
		seen[k] = true
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return refuse(ReasonMalformed)
		}
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		return refuse(ReasonMalformed)
	}
	return nil
}

// unsafeRune reports characters that must never reach a display or a
// downstream parser unchanged: C0 and C1 controls, DEL, bidirectional
// overrides and isolates, and the replacement of an invalid sequence.
func unsafeRune(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f, r >= 0x80 && r <= 0x9f:
		return true
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x200e, r == 0x200f, r == 0x061c:
		return true
	case r == utf8.RuneError:
		return true
	}
	return false
}

// checkText refuses a field that is too long or carries unsafe characters.
func checkText(s string, max int) (string, error) {
	if len(s) > max {
		return "", refuse(ReasonFieldTooLong)
	}
	for _, r := range s {
		if unsafeRune(r) {
			return "", refuse(ReasonBadText)
		}
	}
	return s, nil
}

// cleanMessage replaces unsafe characters by U+FFFD and cuts the text at max
// bytes, on a character boundary.
func cleanMessage(s string, max int) (string, bool) {
	var b strings.Builder
	cut := false
	for _, r := range s {
		if unsafeRune(r) {
			r = utf8.RuneError
		}
		if b.Len()+utf8.RuneLen(r) > max {
			cut = true
			break
		}
		b.WriteRune(r)
	}
	return b.String(), cut
}

func parseAddr(s string) (netip.Addr, error) {
	if s == "" {
		return netip.Addr{}, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, refuse(ReasonBadAddress)
	}
	return a.Unmap(), nil
}

func parsePort(p *int) (uint16, error) {
	if p == nil {
		return 0, nil
	}
	if *p < 1 || *p > 65535 {
		return 0, refuse(ReasonBadPort)
	}
	return uint16(*p), nil // #nosec G115 -- range checked above
}
