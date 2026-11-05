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
}

// Tune changes one rule. Zero fields keep the rule's value.
type Tune struct {
	Rule            string `json:"rule"`
	Threshold       int    `json:"threshold,omitempty"`
	WindowSeconds   int    `json:"window_seconds,omitempty"`
	CooldownSeconds int    `json:"cooldown_seconds,omitempty"`
	Severity        string `json:"severity,omitempty"`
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
	ID              string  `json:"id"`
	Version         int     `json:"version"`
	Title           string  `json:"title"`
	Severity        string  `json:"severity"`
	Type            Type    `json:"type"`
	Filter          Filter  `json:"filter"`
	Then            *Filter `json:"then,omitempty"`
	GroupBy         Field   `json:"group_by"`
	Distinct        Field   `json:"distinct,omitempty"`
	Threshold       int     `json:"threshold,omitempty"`
	WindowSeconds   int     `json:"window_seconds,omitempty"`
	CooldownSeconds int     `json:"cooldown_seconds,omitempty"`
}

var orgRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Ruleset is a validated set of rules and allow entries.
type Ruleset struct {
	Rules []Rule
	Allow []Allow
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
	if len(s.Disable) > maxRuleIDsPerList || len(s.Tune) > maxRuleIDsPerList || len(s.Allow) > 4096 || len(s.Rules) > maxCustomRules {
		return Ruleset{}, errors.New("detect: settings too large")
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
		if err := add(r); err != nil {
			return Ruleset{}, err
		}
	}
	for _, t := range s.Tune {
		r, ok := byID[t.Rule]
		if !ok {
			return Ruleset{}, fmt.Errorf("detect: tune: unknown rule %q", t.Rule)
		}
		if t.Threshold < 0 || t.WindowSeconds < 0 || t.CooldownSeconds < 0 {
			return Ruleset{}, fmt.Errorf("detect: tune %q: negative value", t.Rule)
		}
		// Checked before the conversion: a huge count of seconds would
		// overflow and wrap into a valid-looking duration.
		if t.WindowSeconds > maxRuleSeconds || t.CooldownSeconds > maxRuleSeconds {
			return Ruleset{}, fmt.Errorf("detect: tune %q: window and cooldown must be at most %d seconds", t.Rule, maxRuleSeconds)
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
	var rs Ruleset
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

func seconds(n int) time.Duration { return time.Duration(n) * time.Second }

func (s RuleSpec) rule() (Rule, error) {
	sev, err := ParseSeverity(s.Severity)
	if err != nil {
		return Rule{}, fmt.Errorf("detect: rule %q: %w", s.ID, err)
	}
	if s.WindowSeconds < 0 || s.CooldownSeconds < 0 || s.WindowSeconds > maxRuleSeconds || s.CooldownSeconds > maxRuleSeconds {
		return Rule{}, fmt.Errorf("detect: rule %q: window and cooldown must be between 0 and %d seconds", s.ID, maxRuleSeconds)
	}
	return Rule{
		ID: s.ID, Version: s.Version, Title: s.Title, Severity: sev, Type: s.Type,
		Filter: s.Filter, Then: s.Then, GroupBy: s.GroupBy, Distinct: s.Distinct, Threshold: s.Threshold,
		Window: seconds(s.WindowSeconds), Cooldown: seconds(s.CooldownSeconds),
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
	}
	cs := make([]canon, len(rules))
	for i, r := range rules {
		cs[i] = canon{Rule: r, WindowNS: int64(r.Window), CooldownNS: int64(r.cooldown())}
	}
	allow := make([]string, len(rs.Allow))
	for i, a := range rs.Allow {
		allow[i] = a.Rule + "\x00" + a.Org + "\x00" + a.exact + "\x00" + a.prefix.String()
	}
	sort.Strings(allow)
	b, _ := json.Marshal(struct {
		Rules []canon  `json:"rules"`
		Allow []string `json:"allow"`
	}{cs, allow})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
