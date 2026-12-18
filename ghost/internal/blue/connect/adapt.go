// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package connect holds the source connectors of the blue module (palier
// D2): adapters from real log formats (syslog, Windows events, cloud audit
// logs, network flows, endpoint agents) to the GHOST normalized event
// format v1, and the transports that receive them (listening sockets, files
// written by a forwarder, polling of an endpoint agent's API).
//
// Connectors add no trust: what they produce is a v1 record, which the
// collector validates, attributes to a mandate, journals and stores exactly
// like a pushed batch. A native record an adapter cannot read is not dropped:
// it is handed to the collector as a JSON string, refused there as malformed
// and counted in the ledger. Everything is bounded (record size, batch size,
// queue length, connections), and every external integration is configured
// by environment variables (.env.example), with a simulated mode for tests
// and demonstrations.
package connect

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Format names a native format.
type Format string

const (
	FormatV1         Format = "v1"         // already GHOST v1 (a forwarder that converts)
	FormatSyslog     Format = "syslog"     // RFC 5424 or RFC 3164 line
	FormatWindows    Format = "windows"    // Windows event as JSON (Winlogbeat or NXLog)
	FormatCloudTrail Format = "cloudtrail" // AWS CloudTrail record
	FormatCloudAudit Format = "cloudaudit" // neutral cloud audit JSON (actor, action, resource, result)
	FormatZeek       Format = "zeek"       // Zeek conn.log JSON line
	FormatEDR        Format = "edr"        // endpoint agent event, neutral JSON (docs/ghost/BLUE-CONNECTEURS.md)
)

// Formats lists the line formats (NetFlow is binary, received only by its
// listener).
func Formats() []Format {
	return []Format{FormatV1, FormatSyslog, FormatWindows, FormatCloudTrail, FormatCloudAudit, FormatZeek, FormatEDR, FormatWebAccess, FormatCloudflare,
		FormatK8sAudit, FormatGuardDuty, FormatAWSConfig, FormatFilterlog, FormatFortigate, FormatMikroTik, FormatDNS, FormatOpenVPN, FormatSquid}
}

// Context is what an adapter may use besides the record.
type Context struct {
	Now    time.Time // reception time (injected clock)
	Sender string    // address of the sending forwarder, if any
	Host   string    // configured host for formats that do not carry one (flows)
	// Sensor is the verified identity of the sensor that delivered the
	// record (syslog over mutual TLS); empty otherwise.
	Sensor string
}

// Adapter converts one native record into one v1 record. ok is false when
// the record cannot be read.
type Adapter func(raw []byte, c Context) (v1 []byte, ok bool)

// AdapterFor returns the adapter of a line format.
func AdapterFor(f Format) (Adapter, bool) {
	switch f {
	case FormatV1:
		return func(raw []byte, _ Context) ([]byte, bool) { return raw, json.Valid(raw) }, true
	case FormatSyslog:
		return adaptSyslog, true
	case FormatWindows:
		return adaptWindows, true
	case FormatCloudTrail:
		return adaptCloudTrail, true
	case FormatCloudAudit:
		return adaptCloudAudit, true
	case FormatZeek:
		return adaptZeek, true
	case FormatEDR:
		return adaptEDR, true
	case FormatWebAccess:
		return adaptWebAccess, true
	case FormatCloudflare:
		return adaptCloudflare, true
	case FormatK8sAudit:
		return adaptK8sAudit, true
	case FormatGuardDuty:
		return adaptGuardDuty, true
	case FormatAWSConfig:
		return adaptAWSConfig, true
	case FormatFilterlog:
		return adaptFilterlog, true
	case FormatFortigate:
		return adaptFortigate, true
	case FormatMikroTik:
		return adaptMikroTik, true
	case FormatDNS:
		return adaptDNS, true
	case FormatOpenVPN:
		return adaptOpenVPN, true
	case FormatSquid:
		return adaptSquid, true
	}
	return nil, false
}

// Convert runs an adapter; a record it cannot read is returned as a JSON
// string, which the collector refuses as malformed (and counts).
func Convert(a Adapter, raw []byte, c Context) []byte {
	if len(raw) > MaxRecord {
		raw = raw[:MaxRecord]
	}
	if out, ok := a(raw, c); ok {
		return out
	}
	return unreadable(raw)
}

// maxUnreadable bounds what is kept of a record no adapter could read: the
// collector refuses it as malformed and keeps nothing of it, so carrying
// the whole record (up to MaxRecord, and up to six times more once
// quoted) would only let a hostile sender fill the queues' memory.
const maxUnreadable = 256

// unreadable is the JSON string handed to the collector for a record that
// could not be read: its first bytes, for the ledger count only.
func unreadable(raw []byte) []byte {
	if len(raw) > maxUnreadable {
		raw = raw[:maxUnreadable]
	}
	quoted, _ := json.Marshal(strings.ToValidUTF8(string(raw), "\ufffd"))
	return quoted
}

// MaxRecord bounds one native record.
const MaxRecord = 64 << 10

// v1 is the GHOST normalized event, as the collector reads it.
type v1 struct {
	ID      string            `json:"id,omitempty"`
	Time    string            `json:"time"`
	Kind    string            `json:"kind"`
	Action  string            `json:"action"`
	Outcome string            `json:"outcome,omitempty"`
	Host    string            `json:"host"`
	User    string            `json:"user,omitempty"`
	Process string            `json:"process,omitempty"`
	SrcIP   string            `json:"src_ip,omitempty"`
	SrcPort *int              `json:"src_port,omitempty"`
	DstIP   string            `json:"dst_ip,omitempty"`
	DstPort *int              `json:"dst_port,omitempty"`
	Message string            `json:"message,omitempty"`
	Attrs   map[string]string `json:"attrs,omitempty"`
}

func (e v1) marshal() ([]byte, bool) {
	if e.Host == "" || e.Kind == "" || e.Action == "" || e.Time == "" {
		return nil, false
	}
	b, err := json.Marshal(e)
	return b, err == nil
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func port(p int) *int {
	if p < 1 || p > 65535 {
		return nil
	}
	return &p
}

var nonToken = regexp.MustCompile(`[^a-z0-9._-]+`)

// token turns a free name into an action or attribute key the collector
// accepts ("4625", "AttachUserPolicy" -> "attachuserpolicy").
func token(s string) string {
	t := strings.Trim(nonToken.ReplaceAllString(strings.ToLower(s), "-"), "-._")
	if len(t) > 48 {
		t = t[:48]
	}
	if t == "" {
		return "unknown"
	}
	return t
}

// field keeps a value for a user, process or attribute: printable, at most
// 256 bytes on a character boundary; anything else is dropped (empty).
func field(s string) string {
	s = strings.TrimSpace(s)
	if !utf8.ValidString(s) {
		return ""
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c {
			return ""
		}
	}
	for len(s) > 256 {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return s
}

// message keeps free text bounded (the collector cleans it further).
func message(s string) string {
	if len(s) > 2048 {
		s = s[:2048]
	}
	return strings.ToValidUTF8(s, "\ufffd")
}
