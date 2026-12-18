// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detect

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Settings are the administrator's choices (world.json "blue.detection").
// The built-in catalogue is the starting point; nothing here can lift a
// bound of the engine.
type Settings struct {
	// Disable lists rules turned off.
	Disable []string `json:"disable,omitempty"`
	// Tune adjusts a rule's threshold, window, cooldown or severity.
	Tune []Tune `json:"tune,omitempty"`
	// Allow lists entities a rule must not alert on.
	Allow []AllowSpec `json:"allow,omitempty"`
	// Rules are the administrator's own rules, in the same form as the
	// built-in ones.
	Rules []RuleSpec `json:"rules,omitempty"`
	// Intel declares the threat intelligence indicator lists (D3); each
	// list gets an indicator rule "intel.<id>".
	Intel []IntelSpec `json:"intel,omitempty"`
	// Timezone is the IANA time zone of the monitored organizations (for
	// instance "Europe/Paris"): the hours of the time_slot field and of the
	// seasonal baselines are read in it (E4). Empty: UTC.
	Timezone string `json:"timezone,omitempty"`
	// RequireReview (B15) refuses an administrator rule without a review
	// (who, when) or whose generated positive and negative cases fail.
	RequireReview bool `json:"require_review,omitempty"`
}

// IntelSpec declares an indicator list. The file is read by the instance
// (palier D3, package intel); Path is chosen by the administrator.
type IntelSpec struct {
	ID       string   `json:"id"`
	Path     string   `json:"path"`
	Format   string   `json:"format"`   // "lines" or "stix"
	Severity string   `json:"severity"` // of its alerts
	Attack   []string `json:"attack,omitempty"`
}

// IntelRulePrefix prefixes the rule generated for each indicator list.
const IntelRulePrefix = "intel."

// IntelLookup is what an indicator list is compared with: addresses on
// both ends, domains, file digests.
var IntelLookup = []Field{FieldSrcIP, FieldDstIP, FieldDomain, FieldSHA256}

// maxIntelLists bounds the indicator lists.
const maxIntelLists = 64

// Tune changes one rule. Zero fields keep the rule's value.
type Tune struct {
	Rule            string `json:"rule"`
	Threshold       int    `json:"threshold,omitempty"`
	WindowSeconds   int    `json:"window_seconds,omitempty"`
	CooldownSeconds int    `json:"cooldown_seconds,omitempty"`
	Severity        string `json:"severity,omitempty"`
	LearnSeconds    int    `json:"learn_seconds,omitempty"`
	Sigma           int    `json:"sigma,omitempty"`
	// Except replaces the rule's exclusion of events (Rule.Except): for
	// instance, exempting the change actions of the provisioning account
	// from "account.privileged-group-add". ClearExcept removes the rule's
	// exclusion, built-in ones included, restoring the unrefined rule.
	// Setting both is refused.
	Except      *Filter `json:"except,omitempty"`
	ClearExcept bool    `json:"clear_except,omitempty"`
}

// AllowSpec exempts an entity of one organization from a rule ("*" for
// every rule). Value is compared with the rule's group_by field: an exact
// host name, a user name (any case), or an address or address range.
type AllowSpec struct {
	Rule  string `json:"rule"`
	Org   string `json:"org"`
	Value string `json:"value"`
}

// RuleSpec is the configuration form of a Rule.
type RuleSpec struct {
	// Review is who reviewed the rule and when (B15).
	Review          *Review  `json:"review,omitempty"`
	ID              string   `json:"id"`
	Version         int      `json:"version"`
	Title           string   `json:"title"`
	Severity        string   `json:"severity"`
	Type            Type     `json:"type"`
	Filter          Filter   `json:"filter"`
	Then            *Filter  `json:"then,omitempty"`
	Except          *Filter  `json:"except,omitempty"`
	GroupBy         Field    `json:"group_by"`
	Distinct        Field    `json:"distinct,omitempty"`
	Threshold       int      `json:"threshold,omitempty"`
	WindowSeconds   int      `json:"window_seconds,omitempty"`
	CooldownSeconds int      `json:"cooldown_seconds,omitempty"`
	Attack          []string `json:"attack,omitempty"`
	LearnSeconds    int      `json:"learn_seconds,omitempty"`
	Sigma           int      `json:"sigma,omitempty"`
	List            string   `json:"list,omitempty"`
	Lookup          []Field  `json:"lookup,omitempty"`
	Measure         string   `json:"measure,omitempty"`
	Seasonal        bool     `json:"seasonal,omitempty"`
}

// tzRE is the form of an IANA time zone name (no path tricks reach the
// zone database).
var tzRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+-]{0,30}(/[A-Za-z0-9_+-]{1,30}){0,2}$`)

var orgRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Ruleset is a validated set of rules and allow entries.
type Ruleset struct {
	Rules []Rule
	Allow []Allow
	// Timezone is the validated Settings.Timezone (empty: UTC).
	Timezone string
}

// Location returns the time zone of the ruleset (UTC when unset or
// unknown: Build has already refused an unknown one).
func (rs Ruleset) Location() *time.Location {
	if rs.Timezone == "" {
		return time.UTC
	}
	loc, err := time.LoadLocation(rs.Timezone)
	if err != nil {
		return time.UTC
	}
	return loc
}

// Allow is a validated allow entry.
type Allow struct {
	Rule   string // "*" for every rule
	Org    string
	exact  string       // normalized value, for a name or a user
	prefix netip.Prefix // for an address or a range
}

const maxCustomRules = 256

// Build applies the settings to the built-in catalogue and validates the
// result. Anything unknown, duplicated or out of bounds is refused.
func (s Settings) Build() (Ruleset, error) {
	if len(s.Disable) > maxRuleIDsPerList || len(s.Tune) > maxRuleIDsPerList || len(s.Allow) > 4096 || len(s.Rules) > maxCustomRules || len(s.Intel) > maxIntelLists {
		return Ruleset{}, errors.New("detect: settings too large")
	}
	if s.Timezone != "" {
		if _, err := time.LoadLocation(s.Timezone); err != nil || !tzRE.MatchString(s.Timezone) {
			return Ruleset{}, fmt.Errorf("detect: unknown time zone %q (an IANA name such as Europe/Paris)", s.Timezone)
		}
	}
	byID := map[string]*Rule{}
	var order []string
	add := func(r Rule) error {
		if _, dup := byID[r.ID]; dup {
			return fmt.Errorf("detect: rule %q declared twice", r.ID)
		}
		rc := r
		byID[r.ID] = &rc
		order = append(order, r.ID)
		return nil
	}
	for _, r := range Builtin() {
		if err := r.validate(true); err != nil {
			return Ruleset{}, err
		}
		if err := add(r); err != nil {
			return Ruleset{}, err
		}
	}
	for _, spec := range s.Rules {
		r, err := spec.rule()
		if err != nil {
			return Ruleset{}, err
		}
		if err := r.validate(false); err != nil {
			return Ruleset{}, err
		}
		if s.RequireReview {
			if err := spec.Review.check(); err != nil {
				return Ruleset{}, fmt.Errorf("detect: rule %s: %w", r.ID, err)
			}
			if res := SelfTest(r); !res.OK() {
				return Ruleset{}, fmt.Errorf("detect: rule %s fails its generated cases: %+v", r.ID, res)
			}
		}
		if err := add(r); err != nil {
			return Ruleset{}, err
		}
	}
	for _, l := range s.Intel {
		r, err := l.rule()
		if err != nil {
			return Ruleset{}, err
		}
		if err := r.validate(false); err != nil {
			return Ruleset{}, err
		}
		if err := add(r); err != nil {
			return Ruleset{}, err
		}
	}
	for _, t := range s.Tune {
		r, ok := byID[t.Rule]
		if !ok {
			return Ruleset{}, fmt.Errorf("detect: tune: unknown rule %q", t.Rule)
		}
		if t.Threshold < 0 || t.WindowSeconds < 0 || t.CooldownSeconds < 0 || t.LearnSeconds < 0 || t.Sigma < 0 {
			return Ruleset{}, fmt.Errorf("detect: tune %q: negative value", t.Rule)
		}
		// Checked before the conversion: a huge count of seconds would
		// overflow and wrap into a valid-looking duration. The rule's own
		// bounds are checked after.
		if t.WindowSeconds > maxBaselineSeconds || t.CooldownSeconds > maxRuleSeconds || t.LearnSeconds > maxBaselineSeconds {
			return Ruleset{}, fmt.Errorf("detect: tune %q: duration out of bounds", t.Rule)
		}
		if t.ClearExcept && t.Except != nil {
			return Ruleset{}, fmt.Errorf("detect: tune %q: except and clear_except are exclusive", t.Rule)
		}
		if t.ClearExcept {
			r.Except = nil
		}
		if t.Except != nil {
			ex := *t.Except
			r.Except = &ex
		}
		if t.LearnSeconds > 0 {
			r.Learn = seconds(t.LearnSeconds)
		}
		if t.Sigma > 0 {
			r.Sigma = t.Sigma
		}
		if t.Threshold > 0 {
			r.Threshold = t.Threshold
		}
		if t.WindowSeconds > 0 {
			r.Window = seconds(t.WindowSeconds)
		}
		if t.CooldownSeconds > 0 {
			r.Cooldown = seconds(t.CooldownSeconds)
		}
		if t.Severity != "" {
			sev, err := ParseSeverity(t.Severity)
			if err != nil {
				return Ruleset{}, err
			}
			r.Severity = sev
		}
		if err := r.validate(true); err != nil {
			return Ruleset{}, err
		}
	}
	disabled := map[string]bool{}
	for _, id := range s.Disable {
		if _, ok := byID[id]; !ok {
			return Ruleset{}, fmt.Errorf("detect: disable: unknown rule %q", id)
		}
		disabled[id] = true
	}
	rs := Ruleset{Timezone: s.Timezone}
	for _, id := range order {
		if !disabled[id] {
			rs.Rules = append(rs.Rules, *byID[id])
		}
	}
	for _, a := range s.Allow {
		var group Field
		if a.Rule != "*" {
			r, ok := byID[a.Rule]
			if !ok {
				return Ruleset{}, fmt.Errorf("detect: allow: unknown rule %q", a.Rule)
			}
			group = r.GroupBy
		}
		al, err := parseAllow(a, group)
		if err != nil {
			return Ruleset{}, err
		}
		rs.Allow = append(rs.Allow, al)
	}
	return rs, nil
}

// maxRuleSeconds is MaxRuleWindow in seconds: the bound of every duration
// the settings give in seconds.
const maxRuleSeconds = int(MaxRuleWindow / time.Second)

// maxBaselineSeconds is MaxBaselineWindow in seconds.
const maxBaselineSeconds = int(MaxBaselineWindow / time.Second)

func seconds(n int) time.Duration { return time.Duration(n) * time.Second }

func (s RuleSpec) rule() (Rule, error) {
	sev, err := ParseSeverity(s.Severity)
	if err != nil {
		return Rule{}, fmt.Errorf("detect: rule %q: %w", s.ID, err)
	}
	if s.WindowSeconds < 0 || s.CooldownSeconds < 0 || s.LearnSeconds < 0 ||
		s.WindowSeconds > maxBaselineSeconds || s.CooldownSeconds > maxRuleSeconds || s.LearnSeconds > maxBaselineSeconds {
		return Rule{}, fmt.Errorf("detect: rule %q: duration out of bounds", s.ID)
	}
	if strings.HasPrefix(s.ID, IntelRulePrefix) {
		return Rule{}, fmt.Errorf("detect: rule %q: the %q prefix is kept for the indicator lists", s.ID, IntelRulePrefix)
	}
	return Rule{
		ID: s.ID, Version: s.Version, Title: s.Title, Severity: sev, Type: s.Type,
		Filter: s.Filter, Then: s.Then, Except: s.Except, GroupBy: s.GroupBy, Distinct: s.Distinct, Threshold: s.Threshold,
		Window: seconds(s.WindowSeconds), Cooldown: seconds(s.CooldownSeconds), Attack: s.Attack,
		Learn: seconds(s.LearnSeconds), Sigma: s.Sigma, List: s.List, Lookup: s.Lookup,
		Measure: s.Measure, Seasonal: s.Seasonal,
	}, nil
}

// allKinds lets an indicator rule look at every event.
var allKinds = []monitor.Kind{monitor.KindAuth, monitor.KindProcess, monitor.KindNetwork, monitor.KindFile,
	monitor.KindConfig, monitor.KindSystem, monitor.KindOther}

func (l IntelSpec) rule() (Rule, error) {
	if !ListIDRE.MatchString(l.ID) {
		return Rule{}, fmt.Errorf("detect: intel: invalid list ID %q", l.ID)
	}
	if l.Path == "" || (l.Format != "lines" && l.Format != "stix") {
		return Rule{}, fmt.Errorf("detect: intel %q: a path and a format (lines or stix) are required", l.ID)
	}
	sev, err := ParseSeverity(l.Severity)
	if err != nil {
		return Rule{}, fmt.Errorf("detect: intel %q: %w", l.ID, err)
	}
	return Rule{
		ID: IntelRulePrefix + l.ID, Version: 1, Title: "Activity involving an indicator of the list " + l.ID,
		Severity: sev, Type: TypeIndicator, Filter: Filter{Kinds: allKinds}, GroupBy: FieldHost,
		List: l.ID, Lookup: IntelLookup, Attack: l.Attack,
	}, nil
}

// parseAllow normalizes an allow entry for the field it applies to (any
// field when group is empty, i.e. rule "*").
func parseAllow(a AllowSpec, group Field) (Allow, error) {
	if !orgRE.MatchString(a.Org) {
		return Allow{}, fmt.Errorf("detect: allow: invalid organization %q", a.Org)
	}
	if a.Value == "" || !safeText(a.Value, 256) {
		return Allow{}, errors.New("detect: allow: invalid value")
	}
	out := Allow{Rule: a.Rule, Org: a.Org}
	ipGroup := group == FieldSrcIP || group == FieldDstIP
	if p, err := netip.ParsePrefix(a.Value); err == nil && (ipGroup || group == "") {
		if p != p.Masked() || p.Addr().Zone() != "" {
			return Allow{}, fmt.Errorf("detect: allow: %q is not a canonical range", a.Value)
		}
		out.prefix = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-unmapBits(p))
		return out, nil
	}
	if ip, err := netip.ParseAddr(a.Value); err == nil && (ipGroup || group == FieldHost || group == "") {
		if ip.Zone() != "" {
			return Allow{}, errors.New("detect: allow: zoned address")
		}
		ip = ip.Unmap()
		out.prefix = netip.PrefixFrom(ip, ip.BitLen())
		return out, nil
	}
	switch group {
	case FieldSrcIP, FieldDstIP:
		return Allow{}, fmt.Errorf("detect: allow: rule %q groups on addresses: %q is not one", a.Rule, a.Value)
	case FieldHost:
		n, err := policy.NormalizeTarget(a.Value)
		if err != nil || strings.Contains(n, "/") {
			return Allow{}, fmt.Errorf("detect: allow: invalid host %q", a.Value)
		}
		out.exact = n
	default: // user, or any field for "*"
		out.exact = strings.ToLower(a.Value)
	}
	return out, nil
}

func unmapBits(p netip.Prefix) int {
	if p.Addr().Is4In6() {
		return 96
	}
	return 0
}

// allows reports whether the entry exempts value of field for rule and org.
func (a Allow) allows(rule, org string, f Field, v string) bool {
	if (a.Rule != "*" && a.Rule != rule) || a.Org != org {
		return false
	}
	if a.prefix.IsValid() {
		ip, err := netip.ParseAddr(v)
		return err == nil && (f == FieldSrcIP || f == FieldDstIP || f == FieldHost) && a.prefix.Contains(ip)
	}
	return a.exact == v
}

// Digest identifies the ruleset: the SHA-256 of its canonical JSON, rules
// sorted by ID. It is journaled when detection starts.
func (rs Ruleset) Digest() string {
	rules := append([]Rule(nil), rs.Rules...)
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	type canon struct {
		Rule
		WindowNS   int64 `json:"window_ns"`
		CooldownNS int64 `json:"cooldown_ns"`
		LearnNS    int64 `json:"learn_ns,omitempty"`
	}
	cs := make([]canon, len(rules))
	for i, r := range rules {
		cs[i] = canon{Rule: r, WindowNS: int64(r.Window), CooldownNS: int64(r.cooldown()), LearnNS: int64(r.Learn)}
	}
	allow := make([]string, len(rs.Allow))
	for i, a := range rs.Allow {
		allow[i] = a.Rule + "\x00" + a.Org + "\x00" + a.exact + "\x00" + a.prefix.String()
	}
	sort.Strings(allow)
	b, _ := json.Marshal(struct {
		Rules    []canon  `json:"rules"`
		Allow    []string `json:"allow"`
		Timezone string   `json:"timezone,omitempty"`
	}{cs, allow, rs.Timezone})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
