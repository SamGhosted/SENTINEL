// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ocsf

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Validation against the official OCSF schema (B13). The schema is the
// export published by the OCSF project (https://schema.ocsf.io/<version>/
// export/schema); a trimmed copy for the classes GHOST emits is embedded
// (schema_1.3.0.json, refreshed by "ghostd ocsf-schema"), and the CI also
// checks against the live export.

//go:embed schema_1.3.0.json
var embedded []byte

var official = func() *Schema {
	s, err := LoadSchema(bytes.NewReader(embedded))
	if err != nil {
		panic("ocsf: embedded schema: " + err.Error())
	}
	return s
}()

// Official returns the embedded official schema (classes GHOST emits).
func Official() *Schema { return official }

// classAttrs returns the attributes of a class (nil if unknown).
func (s *Schema) classAttrs(uid int) map[string]Attr {
	if uid == 0 {
		return s.BaseEvent.Attributes
	}
	if c := s.byUID[uid]; c != nil {
		return c.Attributes
	}
	return nil
}

// Attr is one attribute of a class or an object.
type Attr struct {
	Type        string                     `json:"type"`
	Requirement string                     `json:"requirement,omitempty"`
	IsArray     bool                       `json:"is_array,omitempty"`
	ObjectType  string                     `json:"object_type,omitempty"`
	Enum        map[string]json.RawMessage `json:"enum,omitempty"`
	// Profile names the OCSF profile the attribute belongs to: it is
	// required only when the record declares that profile.
	Profile string `json:"profile,omitempty"`
}

type entity struct {
	UID         *int            `json:"uid,omitempty"`
	CategoryUID *int            `json:"category_uid,omitempty"`
	Attributes  map[string]Attr `json:"attributes"`
}

// Schema is the parsed OCSF export.
type Schema struct {
	Version string `json:"version"`
	Types   map[string]struct {
		Type string `json:"type,omitempty"`
	} `json:"types"`
	BaseEvent entity            `json:"base_event"`
	Classes   map[string]entity `json:"classes"`
	Objects   map[string]entity `json:"objects"`

	byUID    map[int]*entity
	profiles map[string]bool // of the record being validated
}

// LoadSchema reads an OCSF schema export (full or trimmed).
func LoadSchema(r io.Reader) (*Schema, error) {
	var s Schema
	if err := json.NewDecoder(r).Decode(&s); err != nil {
		return nil, fmt.Errorf("ocsf: schema unreadable: %w", err)
	}
	if s.Version == "" || len(s.Classes) == 0 || len(s.Objects) == 0 {
		return nil, fmt.Errorf("ocsf: not an OCSF schema export")
	}
	s.byUID = map[int]*entity{}
	for n := range s.Classes {
		c := s.Classes[n]
		if c.UID != nil {
			s.byUID[*c.UID] = &c
		}
	}
	return &s, nil
}

// Issue is one difference between a record and the schema.
type Issue struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

func (i Issue) String() string { return i.Path + ": " + i.Reason }

// Validate checks a record: known class, consistent identifiers, required
// attributes present, no attribute outside the schema, types and enums.
func (s *Schema) Validate(r Record) []Issue {
	var out []Issue
	add := func(p, why string) { out = append(out, Issue{p, why}) }
	cu, ok := intOf(r["class_uid"])
	if !ok {
		return []Issue{{"class_uid", "missing or not an integer"}}
	}
	var cls *entity
	if cu == 0 {
		b := s.BaseEvent
		cls = &b
	} else if cls = s.byUID[cu]; cls == nil {
		return []Issue{{"class_uid", "class " + strconv.Itoa(cu) + " is not in OCSF " + s.Version}}
	}
	if cls.CategoryUID != nil {
		if c, _ := intOf(r["category_uid"]); c != *cls.CategoryUID {
			add("category_uid", fmt.Sprintf("%d, the class belongs to category %d", c, *cls.CategoryUID))
		}
	}
	act, _ := intOf(r["activity_id"])
	if t, _ := intOf(r["type_uid"]); t != cu*100+act {
		add("type_uid", fmt.Sprintf("%d, expected class_uid*100+activity_id = %d", t, cu*100+act))
	}
	profiles := map[string]bool{}
	if m, ok := r["metadata"].(map[string]any); ok {
		if l, ok := m["profiles"].([]any); ok {
			for _, p := range l {
				if ps, ok := p.(string); ok {
					profiles[ps] = true
				}
			}
		}
	}
	s.profiles = profiles
	s.object("", cls.Attributes, r, add, 0)
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func (s *Schema) object(prefix string, attrs map[string]Attr, m map[string]any, add func(string, string), depth int) {
	if depth > 8 {
		return
	}
	names := make([]string, 0, len(attrs))
	for n := range attrs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if a := attrs[n]; a.Requirement == "required" && (a.Profile == "" || s.profiles[a.Profile]) {
			if _, ok := m[n]; !ok {
				add(prefix+n, "required attribute missing")
			}
		}
	}
	for k, v := range m {
		a, ok := attrs[k]
		if !ok {
			add(prefix+k, "attribute not in the schema")
			continue
		}
		if a.IsArray {
			l, ok := v.([]any)
			if !ok {
				add(prefix+k, "must be an array")
				continue
			}
			for i, e := range l {
				s.value(fmt.Sprintf("%s%s[%d]", prefix, k, i), a, e, add, depth)
			}
			continue
		}
		s.value(prefix+k, a, v, add, depth)
	}
}

func (s *Schema) value(path string, a Attr, v any, add func(string, string), depth int) {
	base := a.Type
	for i := 0; i < 4; i++ {
		t, ok := s.Types[base]
		if !ok || t.Type == "" {
			break
		}
		base = t.Type
	}
	switch base {
	case "object_t":
		m, ok := v.(map[string]any)
		if !ok {
			add(path, "must be an object")
			return
		}
		if a.ObjectType == "object" {
			return // free-form object ("unmapped")
		}
		o, ok := s.Objects[a.ObjectType]
		if !ok {
			add(path, "object "+a.ObjectType+" not in the schema")
			return
		}
		s.object(path+".", o.Attributes, m, add, depth+1)
	case "integer_t", "long_t":
		n, ok := intOf(v)
		if !ok {
			add(path, "must be an integer")
			return
		}
		if len(a.Enum) > 0 {
			if _, ok := a.Enum[strconv.Itoa(n)]; !ok {
				add(path, strconv.Itoa(n)+" is not a value of the enumeration")
			}
		}
	case "float_t":
		if _, ok := v.(float64); !ok {
			if _, ok := intOf(v); !ok {
				add(path, "must be a number")
			}
		}
	case "string_t":
		if _, ok := v.(string); !ok {
			add(path, "must be a string")
		}
	case "boolean_t":
		if _, ok := v.(bool); !ok {
			add(path, "must be a boolean")
		}
	case "json_t":
	default:
		add(path, "unknown type "+a.Type)
	}
}

func intOf(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case uint64:
		if n <= math.MaxInt32 {
			return int(n), true
		}
		return int(n & math.MaxInt32), true
	case float64:
		if n == math.Trunc(n) {
			return int(n), true
		}
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	}
	return 0, false
}

// Normalize turns a Record into plain JSON values (as a consumer reads it).
func Normalize(r Record) (Record, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	var out Record
	return out, json.Unmarshal(b, &out)
}

// Trim keeps the classes GHOST emits and the objects they reach, for the
// embedded copy.
func (s *Schema) Trim(uids []int) *Schema {
	t := &Schema{Version: s.Version, Types: s.Types, BaseEvent: s.BaseEvent, Classes: map[string]entity{}, Objects: map[string]entity{}}
	var walk func(attrs map[string]Attr, depth int)
	walk = func(attrs map[string]Attr, depth int) {
		for n, a := range attrs {
			a.Enum = keysOnly(a.Enum)
			attrs[n] = a
			if a.ObjectType == "" || depth > 8 {
				continue
			}
			if _, done := t.Objects[a.ObjectType]; done {
				continue
			}
			o, ok := s.Objects[a.ObjectType]
			if !ok {
				continue
			}
			cp := entity{Attributes: map[string]Attr{}}
			for k, v := range o.Attributes {
				cp.Attributes[k] = v
			}
			t.Objects[a.ObjectType] = cp
			walk(cp.Attributes, depth+1)
		}
	}
	want := map[int]bool{}
	for _, u := range uids {
		want[u] = true
	}
	for n, c := range s.Classes {
		if c.UID != nil && want[*c.UID] {
			cp := entity{UID: c.UID, CategoryUID: c.CategoryUID, Attributes: map[string]Attr{}}
			for k, v := range c.Attributes {
				cp.Attributes[k] = v
			}
			t.Classes[n] = cp
			walk(cp.Attributes, 0)
		}
	}
	be := entity{Attributes: map[string]Attr{}}
	for k, v := range s.BaseEvent.Attributes {
		be.Attributes[k] = v
	}
	t.BaseEvent = be
	walk(be.Attributes, 0)
	return t
}

func keysOnly(e map[string]json.RawMessage) map[string]json.RawMessage {
	if len(e) == 0 {
		return nil
	}
	out := make(map[string]json.RawMessage, len(e))
	for k := range e {
		out[k] = json.RawMessage("{}")
	}
	return out
}

// Classes lists the class identifiers GHOST emits.
func Classes() []int {
	return []int{ClassFileSystem, ClassProcess, ClassAccountChange, ClassAuthentication, ClassAuthorizeSession, ClassGroupManagement, ClassNetwork}
}

// Samples are one event per GHOST action mapped to OCSF and per kind, with
// every field filled: the validation corpus.
func Samples() []monitor.Event {
	t := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	base := func(k monitor.Kind, action string) monitor.Event {
		return monitor.Event{Seq: 1, Source: "src-1", SourceEventID: "e-1", Org: "acme", MandateID: "m-1", AssetID: "a-1",
			Received: t.Add(time.Second), Time: t, Kind: k, Action: action, Outcome: monitor.OutcomeSuccess, Host: "host.acme.example",
			User: "alice", Process: "sshd", SrcIP: netip.MustParseAddr("203.0.113.5"), SrcPort: 51000,
			DstIP: netip.MustParseAddr("2001:db8::1"), DstPort: 22, Message: "sample", Attrs: map[string]string{"k": "v"}}
	}
	var out []monitor.Event
	actions := make([]string, 0, len(byAction))
	for a := range byAction {
		actions = append(actions, a)
	}
	sort.Strings(actions)
	for _, a := range actions {
		out = append(out, base(monitor.KindOther, a))
	}
	for _, k := range []monitor.Kind{monitor.KindAuth, monitor.KindProcess, monitor.KindNetwork, monitor.KindFile, monitor.KindConfig, monitor.KindSystem, monitor.KindOther} {
		e := base(k, "unmapped.action")
		e.Outcome = monitor.OutcomeUnknown
		out = append(out, e)
	}
	return out
}
