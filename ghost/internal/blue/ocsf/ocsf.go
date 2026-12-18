// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package ocsf converts GHOST events (format v1, package monitor) to the
// Open Cybersecurity Schema Framework (OCSF), for export to a SIEM or a
// data lake (§4.2 of the November 2026 report, decision D53).
//
// GHOST keeps its own event format inside: the conversion is one way, at
// the edge. It never loses a field silently: what OCSF has no attribute
// for goes into the OCSF "unmapped" object, and every such field, like
// every approximation (an action without an OCSF activity, a kind without
// a class), is listed in the conversion report.
//
// Scope: the classes GHOST events map to — Authentication (3002),
// Authorize Session (3003), Account Change (3001), Group Management (3006),
// Process Activity (1007), Network Activity (4001), File System Activity
// (1001) — and Base Event (0) for the rest. The output
// follows OCSF 1.3 attribute names; it has not been validated against the
// official schema files here (no network): do so before relying on it.
package ocsf

import (
	"encoding/hex"
	"sort"
	"strconv"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Version is the OCSF version whose attribute names are used.
const Version = "1.3.0"

// Class identifiers.
const (
	ClassBase             = 0
	ClassFileSystem       = 1001
	ClassProcess          = 1007
	ClassAccountChange    = 3001
	ClassAuthentication   = 3002
	ClassAuthorizeSession = 3003
	ClassGroupManagement  = 3006
	ClassNetwork          = 4001
)

func categoryOf(class int) int { return class / 1000 }

// Record is one OCSF event (JSON object).
type Record map[string]any

// Note reports one field placed in "unmapped" or one approximation.
type Note struct {
	Field  string `json:"field"`
	Reason string `json:"reason"`
}

// mapping: GHOST action -> OCSF class and activity_id. Actions are those the
// connectors produce (package connect) and the usual synonyms.
type target struct{ class, activity int }

var byAction = map[string]target{
	"login": {ClassAuthentication, 1}, "logon": {ClassAuthentication, 1}, "authentication": {ClassAuthentication, 1},
	"logout": {ClassAuthentication, 2}, "logoff": {ClassAuthentication, 2},
	"privilege.use": {ClassAuthorizeSession, 1},
	"process.start": {ClassProcess, 1}, "process.end": {ClassProcess, 2}, "process.stop": {ClassProcess, 2},
	"conn.open": {ClassNetwork, 1}, "conn.close": {ClassNetwork, 2}, "conn.reset": {ClassNetwork, 3},
	"conn.fail": {ClassNetwork, 4}, "conn.refuse": {ClassNetwork, 5}, "flow": {ClassNetwork, 6},
	"file.create": {ClassFileSystem, 1}, "file.read": {ClassFileSystem, 2}, "file.update": {ClassFileSystem, 3},
	"file.write": {ClassFileSystem, 3}, "file.delete": {ClassFileSystem, 4}, "file.rename": {ClassFileSystem, 5},
	"account.create": {ClassAccountChange, 1}, "account.enable": {ClassAccountChange, 2},
	"account.password.change": {ClassAccountChange, 3}, "account.password.reset": {ClassAccountChange, 4},
	"account.disable": {ClassAccountChange, 5}, "account.delete": {ClassAccountChange, 6},
	"policy.attach": {ClassAccountChange, 7}, "policy.detach": {ClassAccountChange, 8},
	"account.lock": {ClassAccountChange, 9}, "account.unlock": {ClassAccountChange, 99}, // no Unlock activity in OCSF 1.3.0
	"group.member.add": {ClassGroupManagement, 3}, "group.member.remove": {ClassGroupManagement, 4},
}

// byKind is the class of a kind when the action is not in byAction
// (activity 99, Other).
var byKind = map[monitor.Kind]int{
	monitor.KindAuth: ClassAuthentication, monitor.KindProcess: ClassProcess,
	monitor.KindNetwork: ClassNetwork, monitor.KindFile: ClassFileSystem,
}

// Convert returns the OCSF record of e and the notes of the conversion.
func Convert(e monitor.Event) (Record, []Note) {
	var notes []Note
	class, activity := ClassBase, 0
	if t, ok := byAction[e.Action]; ok {
		class, activity = t.class, t.activity
	} else if c, ok := byKind[e.Kind]; ok {
		class, activity = c, 99 // Other
		notes = append(notes, Note{Field: "action", Reason: "action " + e.Action + " has no OCSF activity: activity_id 99 (Other), activity_name keeps it"})
	} else {
		notes = append(notes, Note{Field: "kind", Reason: "no OCSF class for kind " + string(e.Kind) + " / action " + e.Action + ": Base Event"})
	}
	status := map[monitor.Outcome]int{monitor.OutcomeSuccess: 1, monitor.OutcomeFailure: 2}[e.Outcome]
	meta := map[string]any{
		"version":       Version,
		"product":       map[string]any{"name": "GHOST", "vendor_name": "SENTINEL"},
		"uid":           hex.EncodeToString(e.Digest[:]),
		"logged_time":   e.Received.UnixMilli(),
		"original_time": e.Time.UTC().Format("2006-01-02T15:04:05.000Z07:00"),
		"log_name":      e.Source,
		"tenant_uid":    e.Org,
		"sequence":      e.Seq,
	}
	r := Record{
		"class_uid":     class,
		"category_uid":  categoryOf(class),
		"activity_id":   activity,
		"activity_name": e.Action,
		"type_uid":      class*100 + activity,
		"time":          e.Time.UnixMilli(),
		"severity_id":   1, // Informational: an event, not a finding
		"status_id":     status,
		"metadata":      meta,
		"device":        map[string]any{"hostname": e.Host, "type_id": 0}, // type unknown to GHOST
	}
	if e.Outcome != "" {
		r["status"] = string(e.Outcome)
	}
	if e.Message != "" {
		r["message"] = e.Message
	}
	actor := map[string]any{}
	if e.User != "" {
		actor["user"] = map[string]any{"name": e.User}
	}
	if e.Process != "" {
		actor["process"] = map[string]any{"name": e.Process}
	}
	if len(actor) > 0 || class == ClassFileSystem || class == ClassProcess {
		r["actor"] = actor // required by these classes, even empty
	}
	// Objects the class requires (OCSF 1.3.0).
	named := func(n string) map[string]any {
		if n == "" {
			return map[string]any{}
		}
		return map[string]any{"name": n}
	}
	switch class {
	case ClassAuthentication, ClassAccountChange, ClassAuthorizeSession:
		r["user"] = named(e.User)
	case ClassGroupManagement:
		r["group"] = named(e.Attrs["group"])
		if e.User != "" {
			r["user"] = named(e.User)
		}
	case ClassProcess:
		r["process"] = named(e.Process)
	case ClassFileSystem:
		name := e.Attrs["path"]
		if name == "" {
			name = e.Attrs["file"]
		}
		if name == "" {
			name = "unknown"
			notes = append(notes, Note{Field: "file.name", Reason: "the source gave no file name: \"unknown\" (OCSF requires one)"})
		}
		r["file"] = map[string]any{"name": name, "type_id": 0}
	}
	if e.SrcIP.IsValid() {
		ep := map[string]any{"ip": e.SrcIP.String()}
		if e.SrcPort != 0 {
			ep["port"] = e.SrcPort
		}
		r["src_endpoint"] = ep
	}
	if e.DstIP.IsValid() {
		ep := map[string]any{"ip": e.DstIP.String()}
		if e.DstPort != 0 {
			ep["port"] = e.DstPort
		}
		r["dst_endpoint"] = ep
	} else if class == ClassNetwork {
		r["dst_endpoint"] = map[string]any{} // required by the class
	}
	unmapped := map[string]any{}
	put := func(k string, v any, why string) {
		unmapped[k] = v
		notes = append(notes, Note{Field: k, Reason: why})
	}
	// An attribute the class does not have goes to "unmapped".
	if attrs := official.classAttrs(class); attrs != nil {
		keys := make([]string, 0, len(r))
		for k := range r {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if _, ok := attrs[k]; !ok {
				put("ghost."+k, r[k], "the OCSF class "+strconv.Itoa(class)+" has no "+k+" attribute")
				delete(r, k)
			}
		}
	}
	if e.SourceEventID != "" {
		put("ghost.source_event_id", e.SourceEventID, "the source's own identifier (metadata.uid holds GHOST's record digest)")
	}
	put("ghost.mandate", e.MandateID, "GHOST mandate: no OCSF attribute")
	put("ghost.asset", e.AssetID, "GHOST asset: no OCSF attribute")
	if e.Truncated {
		put("ghost.message_truncated", true, "the message was cut at the collector's bound")
	}
	keys := make([]string, 0, len(e.Attrs))
	for k := range e.Attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		put("attrs."+k, e.Attrs[k], "source attribute: no OCSF attribute")
	}
	r["unmapped"] = unmapped
	return r, notes
}
