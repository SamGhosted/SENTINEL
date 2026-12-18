// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detect

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Severity ranks alerts.
type Severity int

const (
	SevInfo Severity = iota + 1
	SevLow
	SevMedium
	SevHigh
	SevCritical
)

var severityNames = map[Severity]string{SevInfo: "info", SevLow: "low", SevMedium: "medium", SevHigh: "high", SevCritical: "critical"}

func (s Severity) String() string {
	if n, ok := severityNames[s]; ok {
		return n
	}
	return "Severity(" + strconv.Itoa(int(s)) + ")"
}

// Valid reports whether s is one of the five severities.
func (s Severity) Valid() bool { _, ok := severityNames[s]; return ok }

// ParseSeverity reads a severity name.
func ParseSeverity(name string) (Severity, error) {
	for s, n := range severityNames {
		if n == name {
			return s, nil
		}
	}
	return 0, fmt.Errorf("detect: unknown severity %q", name)
}

func (s Severity) MarshalText() ([]byte, error) {
	if !s.Valid() {
		return nil, errors.New("detect: invalid severity")
	}
	return []byte(s.String()), nil
}

func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// Field is an event field a rule can group on or count distinct values of.
type Field string

const (
	FieldHost    Field = "host"
	FieldUser    Field = "user"
	FieldSrcIP   Field = "src_ip"
	FieldDstIP   Field = "dst_ip"
	FieldDstPort Field = "dst_port"
	FieldProcess Field = "process"
	FieldAction  Field = "action"
	// FieldDomain and FieldSHA256 read the "domain" and "sha256" attributes
	// (D3: what threat intelligence indicators are compared with).
	FieldDomain Field = "domain"
	FieldSHA256 Field = "sha256"
	// FieldKeyID reads the "key_id" attribute: the identifier of an API
	// key or access key seen in the event (B26).
	FieldKeyID Field = "key_id"
	// FieldTimeSlot is when the event happened, as a week slot: "weekday-14"
	// or "weekend-03" (hour in the ruleset's time zone). A new_value rule on
	// it learns the usual hours of an entity (E4: activity at unusual
	// hours).
	FieldTimeSlot Field = "time_slot"
)

func validField(f Field) bool {
	switch f {
	case FieldHost, FieldUser, FieldSrcIP, FieldDstIP, FieldDstPort, FieldProcess, FieldAction, FieldDomain, FieldSHA256, FieldKeyID, FieldTimeSlot:
		return true
	}
	return false
}

// timeSlot returns the week slot of an instant (FieldTimeSlot).
func timeSlot(t time.Time, loc *time.Location) string {
	t = t.In(loc)
	day := "weekday"
	if wd := t.Weekday(); wd == time.Saturday || wd == time.Sunday {
		day = "weekend"
	}
	return fmt.Sprintf("%s-%02d", day, t.Hour())
}

// seasonSlot is the index (0 to 47) of a week slot: hour, plus 24 on
// weekends.
func seasonSlot(t time.Time, loc *time.Location) int {
	t = t.In(loc)
	i := t.Hour()
	if wd := t.Weekday(); wd == time.Saturday || wd == time.Sunday {
		i += 24
	}
	return i
}

// Address scopes of a filter (E4): "internal" is a private, shared,
// loopback or link-local address (RFC 1918, RFC 6598, RFC 4193…);
// "external" is any other.
const (
	ScopeInternal = "internal"
	ScopeExternal = "external"
)

var sharedSpace = netip.MustParsePrefix("100.64.0.0/10") // RFC 6598

// Internal reports whether an address is of the internal scope.
func Internal(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || sharedSpace.Contains(a)
}

func inScope(a netip.Addr, scope string) bool {
	if scope == "" {
		return true
	}
	if !a.IsValid() {
		return false
	}
	return Internal(a) == (scope == ScopeInternal)
}

// groupable fields are entities (alerts name them).
func groupable(f Field) bool {
	return f == FieldHost || f == FieldUser || f == FieldSrcIP || f == FieldDstIP || f == FieldDomain || f == FieldSHA256 || f == FieldKeyID
}

// value returns the field of ev in its comparison form, or false when the
// event does not carry it. User names are folded to lower case: one account
// spelled with other cases is still one account.
func value(ev monitor.Event, f Field) (string, bool) {
	switch f {
	case FieldHost:
		return ev.Host, ev.Host != ""
	case FieldUser:
		return strings.ToLower(ev.User), ev.User != ""
	case FieldSrcIP:
		return ev.SrcIP.String(), ev.SrcIP.IsValid()
	case FieldDstIP:
		return ev.DstIP.String(), ev.DstIP.IsValid()
	case FieldDstPort:
		return strconv.Itoa(int(ev.DstPort)), ev.DstPort != 0
	case FieldProcess:
		return ev.Process, ev.Process != ""
	case FieldAction:
		return ev.Action, ev.Action != ""
	case FieldDomain:
		d := strings.TrimSuffix(strings.ToLower(ev.Attrs["domain"]), ".")
		return d, d != ""
	case FieldSHA256:
		h := strings.ToLower(ev.Attrs["sha256"])
		return h, h != ""
	case FieldKeyID:
		k := ev.Attrs["key_id"]
		return k, k != ""
	}
	return "", false
}

// Filter selects events. Each non-empty criterion must hold (and); within a
// criterion, any listed value matches (or). Attribute values compare
// case-insensitively.
type Filter struct {
	Kinds    []monitor.Kind      `json:"kinds,omitempty"`
	Actions  []string            `json:"actions,omitempty"`
	Outcomes []monitor.Outcome   `json:"outcomes,omitempty"`
	Attrs    map[string][]string `json:"attrs,omitempty"`
	// Users matches an account name exactly (any case); UserSuffixes matches
	// the end of the account name (any case). Either one is enough. They
	// exist to exempt accounts that are not people (machine accounts end
	// in "$", system pseudo-accounts have fixed names) from rules whose
	// logic assumes a person.
	Users        []string `json:"users,omitempty"`
	UserSuffixes []string `json:"user_suffixes,omitempty"`
	// SrcScope and DstScope keep the events whose source or destination
	// address is "internal" or "external" (E4); an event without that
	// address does not match.
	SrcScope string `json:"src_scope,omitempty"`
	DstScope string `json:"dst_scope,omitempty"`
}

// Match reports whether ev passes the filter.
func (f Filter) Match(ev monitor.Event) bool {
	if len(f.Kinds) > 0 && !contains(f.Kinds, ev.Kind) {
		return false
	}
	if len(f.Actions) > 0 && !contains(f.Actions, ev.Action) {
		return false
	}
	if len(f.Outcomes) > 0 && !contains(f.Outcomes, ev.Outcome) {
		return false
	}
	if !inScope(ev.SrcIP, f.SrcScope) || !inScope(ev.DstIP, f.DstScope) {
		return false
	}
	if len(f.Users) > 0 || len(f.UserSuffixes) > 0 {
		u := strings.ToLower(ev.User)
		hit := false
		for _, want := range f.Users {
			hit = hit || (u != "" && u == strings.ToLower(want))
		}
		for _, suf := range f.UserSuffixes {
			hit = hit || (u != "" && strings.HasSuffix(u, strings.ToLower(suf)))
		}
		if !hit {
			return false
		}
	}
	for k, vals := range f.Attrs {
		v, ok := ev.Attrs[k]
		if !ok {
			return false
		}
		hit := false
		for _, want := range vals {
			hit = hit || strings.EqualFold(v, want)
		}
		if !hit {
			return false
		}
	}
	return true
}

func contains[T comparable](list []T, v T) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

var tokenRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

const maxFilterItems = 32

func (f Filter) validate() error {
	if len(f.Kinds) == 0 && len(f.Actions) == 0 {
		return errors.New("a filter needs kinds or actions")
	}
	if len(f.Kinds) > maxFilterItems || len(f.Actions) > maxFilterItems || len(f.Outcomes) > 3 || len(f.Attrs) > 8 ||
		len(f.Users) > maxFilterItems || len(f.UserSuffixes) > maxFilterItems {
		return errors.New("filter too large")
	}
	for _, sc := range []string{f.SrcScope, f.DstScope} {
		if sc != "" && sc != ScopeInternal && sc != ScopeExternal {
			return fmt.Errorf("unknown address scope %q (internal or external)", sc)
		}
	}
	for _, list := range [][]string{f.Users, f.UserSuffixes} {
		for _, u := range list {
			if u == "" || !safeText(u, 256) {
				return errors.New("invalid account name or suffix")
			}
		}
	}
	for _, k := range f.Kinds {
		switch k {
		case monitor.KindAuth, monitor.KindProcess, monitor.KindNetwork, monitor.KindFile, monitor.KindConfig, monitor.KindSystem, monitor.KindOther:
		default:
			return fmt.Errorf("unknown kind %q", k)
		}
	}
	for _, a := range f.Actions {
		if !tokenRE.MatchString(a) {
			return fmt.Errorf("invalid action %q", a)
		}
	}
	for _, o := range f.Outcomes {
		if o != monitor.OutcomeSuccess && o != monitor.OutcomeFailure && o != monitor.OutcomeUnknown {
			return fmt.Errorf("unknown outcome %q", o)
		}
	}
	for k, vals := range f.Attrs {
		if !tokenRE.MatchString(k) || len(vals) == 0 || len(vals) > maxFilterItems {
			return fmt.Errorf("invalid attribute criterion %q", k)
		}
		for _, v := range vals {
			if !safeText(v, 256) {
				return fmt.Errorf("invalid value for attribute %q", k)
			}
		}
	}
	return nil
}

// Type is the shape of a rule.
type Type string

const (
	// TypeMatch fires on every event that passes Filter.
	TypeMatch Type = "match"
	// TypeThreshold fires when Threshold events pass Filter for one entity
	// within Window.
	TypeThreshold Type = "threshold"
	// TypeDistinct fires when Threshold distinct values of Distinct are seen
	// in events passing Filter for one entity within Window.
	TypeDistinct Type = "distinct"
	// TypeSequence fires when an event passing Then follows at least
	// Threshold events passing Filter for the same entity within Window.
	TypeSequence Type = "sequence"
	// TypeNewValue (behavioural, D3) fires when an entity shows a value of
	// Distinct it did not show within Window (the memory), once the entity
	// has been observed for Learn: an account authenticating from an
	// address never seen for it, for instance.
	TypeNewValue Type = "new_value"
	// TypeSpike (anomaly, D3) counts the events passing Filter per entity
	// in buckets of Window, keeps a moving baseline of these counts, and
	// fires when the current bucket reaches Threshold and exceeds the
	// baseline mean by Sigma standard deviations, once Learn of history has
	// been observed.
	TypeSpike Type = "spike"
	// TypeIndicator (threat intelligence, D3) fires when one of the Lookup
	// fields of an event passing Filter is in the indicator list List.
	TypeIndicator Type = "indicator"
)

// Rule is one detection rule. Durations are whole seconds in JSON.
type Rule struct {
	ID       string   `json:"id"`
	Version  int      `json:"version"`
	Title    string   `json:"title"`
	Severity Severity `json:"severity"`
	Type     Type     `json:"type"`
	Filter   Filter   `json:"filter"`
	Then     *Filter  `json:"then,omitempty"`
	// Except exempts the events it matches from the rule, whatever they
	// would otherwise do (count, close a sequence, teach a baseline). It
	// is how a rule leaves out legitimate activity of a known shape; the
	// exempted events are counted (RuleStats.Excluded). Unlike an allow
	// entry, which exempts one entity (host, user, address), it exempts a
	// kind of event.
	Except   *Filter `json:"except,omitempty"`
	GroupBy  Field   `json:"group_by"`
	Distinct Field   `json:"distinct,omitempty"`
	// Threshold is the count that fires (threshold, distinct, sequence).
	Threshold int `json:"threshold,omitempty"`
	// Window is how far back events count (threshold, distinct, sequence).
	Window time.Duration `json:"-"`
	// Cooldown is the minimum time between two alerts of this rule for one
	// entity. Zero means Window, or 10 minutes for a match rule.
	Cooldown time.Duration `json:"-"`
	// Attack lists the MITRE ATT&CK techniques the rule detects (D3).
	Attack []string `json:"attack,omitempty"`
	// Learn is the history needed before a behavioural rule may fire
	// (new_value, spike).
	Learn time.Duration `json:"-"`
	// Sigma is the deviation factor of a spike rule (1 to 20).
	Sigma int `json:"sigma,omitempty"`
	// List and Lookup: the indicator list and the fields compared with it
	// (indicator rules).
	List   string  `json:"list,omitempty"`
	Lookup []Field `json:"lookup,omitempty"`
	// Measure makes a spike rule add up a numeric attribute of the events
	// ("bytes" or "packets") instead of counting them; Threshold is then in
	// that unit (E4: unusual outbound volume).
	Measure string `json:"measure,omitempty"`
	// Seasonal makes a spike rule keep one baseline per week slot (hour of
	// the day, weekdays apart from weekends) instead of one: the night is
	// compared with past nights, Monday morning with past mornings (E4).
	Seasonal bool `json:"seasonal,omitempty"`
}

// Measures a spike rule may add up.
var measures = map[string]bool{"bytes": true, "packets": true}

// Bounds of a rule.
const (
	MaxThreshold  = 10_000
	MaxRuleWindow = 24 * time.Hour
	// MaxBaselineWindow bounds the memory and learning time of the
	// behavioural rules (new_value, spike).
	MaxBaselineWindow = 90 * 24 * time.Hour
	maxSigma          = 20
	// MaxMeasureThreshold bounds the threshold of a measuring spike rule
	// (1 PiB).
	MaxMeasureThreshold = 1 << 50
	// MinSeasonalLearn is the least learning of a seasonal rule: every
	// week slot must have been seen.
	MinSeasonalLearn  = 7 * 24 * time.Hour
	DefaultCooldown   = 10 * time.Minute
	reservedPrefix    = "ghost."
	maxTitleBytes     = 160
	maxRuleIDsPerList = 256
)

// cooldown is the effective suppression time.
func (r Rule) cooldown() time.Duration {
	switch {
	case r.Cooldown > 0:
		return r.Cooldown
	case r.Type == TypeMatch, r.Type == TypeNewValue, r.Type == TypeIndicator:
		return DefaultCooldown
	default:
		return r.Window
	}
}

// Validate checks a rule. reserved allows the "ghost." prefix, kept for the
// engine's own rules.
func (r Rule) validate(reserved bool) error {
	fail := func(format string, a ...any) error {
		return fmt.Errorf("detect: rule %q: %s", r.ID, fmt.Sprintf(format, a...))
	}
	if !tokenRE.MatchString(r.ID) {
		return fmt.Errorf("detect: invalid rule ID %q", r.ID)
	}
	if !reserved && strings.HasPrefix(r.ID, reservedPrefix) {
		return fail("the %q prefix is reserved", reservedPrefix)
	}
	if r.Version < 1 {
		return fail("version must be at least 1")
	}
	if r.Title == "" || !safeText(r.Title, maxTitleBytes) {
		return fail("title must be 1 to %d bytes of printable text", maxTitleBytes)
	}
	if !r.Severity.Valid() {
		return fail("invalid severity")
	}
	if err := r.Filter.validate(); err != nil {
		return fail("filter: %v", err)
	}
	if r.Except != nil {
		if err := r.Except.validate(); err != nil {
			return fail("except: %v", err)
		}
	}
	if !groupable(r.GroupBy) {
		return fail("group_by must be host, user, src_ip or dst_ip")
	}
	if r.Cooldown < 0 || r.Cooldown > MaxRuleWindow {
		return fail("cooldown must be between 0 and %v", MaxRuleWindow)
	}
	if err := validateAttack(r.Attack); err != nil {
		return fail("%v", err)
	}
	if r.Type != TypeSpike && r.Sigma != 0 {
		return fail("only a spike rule takes sigma")
	}
	if r.Type != TypeNewValue && r.Type != TypeSpike && r.Learn != 0 {
		return fail("only a new_value or spike rule takes learn")
	}
	if r.Type != TypeSpike && (r.Measure != "" || r.Seasonal) {
		return fail("only a spike rule takes measure or seasonal")
	}
	if r.Type != TypeIndicator && (r.List != "" || len(r.Lookup) > 0) {
		return fail("only an indicator rule takes list and lookup")
	}
	switch r.Type {
	case TypeMatch, TypeIndicator:
		if r.Then != nil || r.Distinct != "" || r.Threshold != 0 || r.Window != 0 {
			return fail("a %s rule takes no then, distinct, threshold or window", r.Type)
		}
		if r.Type == TypeIndicator {
			return r.validateIndicator()
		}
		return nil
	case TypeNewValue:
		if r.Then != nil || r.Threshold != 0 || !validField(r.Distinct) || r.Distinct == r.GroupBy {
			return fail("a new_value rule needs a distinct field other than group_by, and no then or threshold")
		}
		if r.Window < time.Hour || r.Window > MaxBaselineWindow {
			return fail("the memory (window) of a new_value rule must be between 1 h and %v", MaxBaselineWindow)
		}
		if r.Learn < 0 || r.Learn > r.Window {
			return fail("learn must be between 0 and the window")
		}
		return nil
	case TypeSpike:
		if r.Then != nil || r.Distinct != "" {
			return fail("a spike rule takes no then or distinct")
		}
		maxT := MaxThreshold
		if r.Measure != "" {
			if !measures[r.Measure] {
				return fail("measure must be bytes or packets")
			}
			maxT = MaxMeasureThreshold
		}
		if r.Threshold < 1 || r.Threshold > maxT {
			return fail("threshold must be between 1 and %d", maxT)
		}
		if r.Window < time.Minute || r.Window > MaxRuleWindow {
			return fail("the bucket (window) of a spike rule must be between 1 min and %v", MaxRuleWindow)
		}
		if r.Seasonal && (r.Window > time.Hour || time.Hour%r.Window != 0 || r.Learn < MinSeasonalLearn) {
			return fail("a seasonal spike rule needs a bucket dividing one hour and at least %v of learning", MinSeasonalLearn)
		}
		if r.Learn < 2*r.Window || r.Learn > MaxBaselineWindow {
			return fail("learn must cover at least two buckets and at most %v", MaxBaselineWindow)
		}
		if r.Sigma < 1 || r.Sigma > maxSigma {
			return fail("sigma must be between 1 and %d", maxSigma)
		}
		return nil
	}
	if r.Threshold < 1 || r.Threshold > MaxThreshold {
		return fail("threshold must be between 1 and %d", MaxThreshold)
	}
	if r.Window < time.Second || r.Window > MaxRuleWindow {
		return fail("window must be between 1 s and %v", MaxRuleWindow)
	}
	switch r.Type {
	case TypeThreshold:
		if r.Then != nil || r.Distinct != "" {
			return fail("a threshold rule takes no then or distinct")
		}
	case TypeDistinct:
		if r.Then != nil || !validField(r.Distinct) || r.Distinct == r.GroupBy {
			return fail("a distinct rule needs a distinct field other than group_by, and no then")
		}
		if r.Threshold < 2 {
			return fail("a distinct rule needs a threshold of at least 2")
		}
	case TypeSequence:
		if r.Then == nil || r.Distinct != "" {
			return fail("a sequence rule needs then, and no distinct")
		}
		if err := r.Then.validate(); err != nil {
			return fail("then: %v", err)
		}
	default:
		return fail("unknown type %q", r.Type)
	}
	return nil
}

// ListIDRE is the form of an indicator list identifier.
var ListIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)

func (r Rule) validateIndicator() error {
	if !ListIDRE.MatchString(r.List) {
		return fmt.Errorf("detect: rule %q: invalid indicator list %q", r.ID, r.List)
	}
	if len(r.Lookup) == 0 || len(r.Lookup) > 8 {
		return fmt.Errorf("detect: rule %q: lookup needs 1 to 8 fields", r.ID)
	}
	seen := map[Field]bool{}
	for _, f := range r.Lookup {
		if !validField(f) || f == FieldTimeSlot || seen[f] {
			return fmt.Errorf("detect: rule %q: invalid or repeated lookup field %q", r.ID, f)
		}
		seen[f] = true
	}
	return nil
}

// safeText reports whether s is valid UTF-8 of at most max bytes without
// control or bidirectional formatting characters.
func safeText(s string, max int) bool {
	if len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		switch {
		case r < 0x20, r == 0x7f, r >= 0x80 && r <= 0x9f,
			r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x200e, r == 0x200f, r == 0x061c:
			return false
		}
	}
	return true
}
