// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detect

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Sigma import (§4.3 of the November 2026 report).
//
// FromSigma translates a Sigma rule into a GHOST match rule, or refuses it
// and says why. The translation is exact or nothing: a construct GHOST
// filters cannot express with the same meaning (substring, wildcard,
// regular expression, "or", "1 of", a field GHOST does not carry…) refuses
// the whole rule. A rule that would match more, or less, than its author
// wrote is never produced.
//
// The input is the rule in JSON: Sigma rules are YAML, and GHOST carries
// no YAML parser; the operator converts the file first (for instance with
// `yq -o=json`). The output is a RuleSpec to review and add to
// "blue.detection.rules"; nothing is loaded by this function.

// SigmaRulePrefix prefixes the ID of an imported rule.
const SigmaRulePrefix = "sigma."

// ErrSigmaUnsupported wraps every refusal of a construct.
var ErrSigmaUnsupported = errors.New("sigma: not translatable exactly")

type sigmaRule struct {
	Title     string                     `json:"title"`
	ID        string                     `json:"id"`
	Status    string                     `json:"status"`
	Level     string                     `json:"level"`
	Tags      []string                   `json:"tags"`
	LogSource map[string]string          `json:"logsource"`
	Detection map[string]json.RawMessage `json:"detection"`
}

// sigmaWindowsEvents is what the Windows connector (connect/windows.go)
// makes of each event ID: kind and possible actions. An event ID filter
// implies these, which GHOST filters require.
var sigmaWindowsEvents = map[string]struct {
	kind    monitor.Kind
	actions []string
}{
	"4624": {monitor.KindAuth, []string{"login"}},
	"4625": {monitor.KindAuth, []string{"login"}},
	"4720": {monitor.KindConfig, []string{"account.create"}},
	"4728": {monitor.KindConfig, []string{"group.member.add"}},
	"4732": {monitor.KindConfig, []string{"group.member.add"}},
	"4756": {monitor.KindConfig, []string{"group.member.add"}},
	"1102": {monitor.KindConfig, []string{"audit.log.cleared"}},
	"4719": {monitor.KindConfig, []string{"audit.policy.changed", "audit.policy.disabled"}},
	"4688": {monitor.KindProcess, []string{"process.start"}},
	"7045": {monitor.KindSystem, []string{"service.install"}},
}

// sigmaAttr maps the Sigma fields the Windows connector keeps, always with
// the same meaning, to event attributes.
var sigmaAttr = map[string]string{
	"EventID":         "event_id",
	"Channel":         "channel",
	"ServiceName":     "service",
	"TargetGroupName": "group",
}

var sigmaIDRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func unsupported(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrSigmaUnsupported, fmt.Sprintf(format, a...))
}

// FromSigma translates one Sigma rule (JSON form).
func FromSigma(raw []byte) (RuleSpec, error) {
	if len(raw) > 64<<10 {
		return RuleSpec{}, errors.New("sigma: rule larger than 64 KiB")
	}
	var r sigmaRule
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&r); err != nil {
		return RuleSpec{}, fmt.Errorf("sigma: %w", err)
	}
	if !sigmaIDRE.MatchString(r.ID) {
		return RuleSpec{}, errors.New("sigma: the rule needs its UUID id (it names the GHOST rule)")
	}
	if r.Status == "deprecated" || r.Status == "unsupported" {
		return RuleSpec{}, unsupported("status %q", r.Status)
	}
	sev, ok := map[string]string{"informational": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}[r.Level]
	if !ok {
		return RuleSpec{}, unsupported("level %q", r.Level)
	}
	spec := RuleSpec{
		ID: SigmaRulePrefix + strings.ToLower(r.ID), Version: 1, Title: r.Title, Severity: sev,
		Type: TypeMatch, GroupBy: FieldHost,
	}
	for _, t := range r.Tags {
		t = strings.ToLower(t)
		if m := regexp.MustCompile(`^attack\.(t[0-9]{4}(\.[0-9]{3})?)$`).FindStringSubmatch(t); m != nil {
			spec.Attack = append(spec.Attack, strings.ToUpper(m[1]))
		}
	}

	// Log source: GHOST's own taxonomy, or the Windows security channel
	// as the Windows connector produces it.
	base := map[string][]string{}
	switch {
	case r.LogSource["product"] == "ghost" && len(r.LogSource) == 1:
	case r.LogSource["product"] == "windows" && r.LogSource["service"] == "security" && len(r.LogSource) == 2:
		base["channel"] = []string{"Security"}
	case r.LogSource["product"] == "windows" && r.LogSource["service"] == "system" && len(r.LogSource) == 2:
		base["channel"] = []string{"System"}
	default:
		return RuleSpec{}, unsupported("log source %v", r.LogSource)
	}

	var cond string
	if c, ok := r.Detection["condition"]; !ok || json.Unmarshal(c, &cond) != nil {
		return RuleSpec{}, unsupported("condition must be one string")
	}
	if _, ok := r.Detection["timeframe"]; ok {
		return RuleSpec{}, unsupported("timeframe")
	}
	// Grammar accepted: SEL ("and" SEL)* ["and" "not" SEL]
	words := strings.Fields(cond)
	var keep, drop []string
	for i := 0; i < len(words); {
		w := words[i]
		switch {
		case i > 0 && w != "and":
			return RuleSpec{}, unsupported("condition %q: only \"and\" and a final \"and not\"", cond)
		case i > 0:
			i++
			if i < len(words) && words[i] == "not" {
				if i+2 != len(words) {
					return RuleSpec{}, unsupported("condition %q: \"not\" only once, at the end", cond)
				}
				drop = []string{words[i+1]}
				i = len(words)
				continue
			}
			if i >= len(words) {
				return RuleSpec{}, unsupported("condition %q", cond)
			}
			w = words[i]
		}
		if strings.ContainsAny(w, "*()|") || w == "not" || w == "or" || w == "of" {
			return RuleSpec{}, unsupported("condition %q", cond)
		}
		keep = append(keep, w)
		i++
	}
	if len(keep) == 0 {
		return RuleSpec{}, unsupported("condition %q", cond)
	}

	f, err := sigmaFilter(r.Detection, keep, base)
	if err != nil {
		return RuleSpec{}, err
	}
	spec.Filter = f
	if len(drop) == 1 {
		// The exclusion only ever sees events that passed the rule's
		// filter: it may carry that filter's attributes, kinds and actions
		// without changing its meaning (GHOST requires kinds or actions in
		// every filter, and TargetUserName needs its event IDs).
		ex, err := sigmaFilter(r.Detection, drop, f.Attrs)
		if err != nil {
			return RuleSpec{}, err
		}
		if len(ex.Kinds) == 0 && len(ex.Actions) == 0 {
			ex.Kinds, ex.Actions = f.Kinds, f.Actions
		}
		spec.Except = &ex
	}
	// The result must pass GHOST's own validation.
	if _, err := (Settings{Rules: []RuleSpec{spec}}).Build(); err != nil {
		return RuleSpec{}, unsupported("%v", err)
	}
	return spec, nil
}

// sigmaFilter ANDs the named selections into one filter.
func sigmaFilter(det map[string]json.RawMessage, names []string, base map[string][]string) (Filter, error) {
	set := map[string][]string{} // GHOST key -> allowed values (OR)
	and := func(key string, vals []string) error {
		if prev, ok := set[key]; ok {
			vals = intersect(prev, vals)
			if len(vals) == 0 {
				return unsupported("selections on %q can never match together", key)
			}
		}
		set[key] = vals
		return nil
	}
	for k, v := range base {
		if err := and("attr:"+k, v); err != nil {
			return Filter{}, err
		}
	}
	var suffixes []string
	targetUser := false
	for _, name := range names {
		raw, ok := det[name]
		if !ok || name == "condition" {
			return Filter{}, unsupported("unknown selection %q", name)
		}
		var sel map[string]json.RawMessage
		if json.Unmarshal(raw, &sel) != nil {
			return Filter{}, unsupported("selection %q is not a field map (lists of maps and keywords mean \"or\")", name)
		}
		for field, rv := range sel {
			vals, err := sigmaValues(rv)
			if err != nil {
				return Filter{}, fmt.Errorf("%w (field %s)", err, field)
			}
			parts := strings.Split(field, "|")
			fld, mods := parts[0], parts[1:]
			switch {
			case len(mods) == 1 && mods[0] == "endswith" && isUserField(fld):
				targetUser = targetUser || fld == "TargetUserName"
				if suffixes != nil {
					return Filter{}, unsupported("two account suffix conditions")
				}
				suffixes = vals
				continue
			case len(mods) > 0:
				return Filter{}, unsupported("modifier %q on %s", strings.Join(mods, "|"), fld)
			}
			key, err := sigmaKey(fld)
			if err != nil {
				return Filter{}, err
			}
			targetUser = targetUser || fld == "TargetUserName"
			if err := and(key, vals); err != nil {
				return Filter{}, err
			}
		}
	}
	f := Filter{}
	if targetUser {
		// TargetUserName is the account of the event ("user") only for
		// these event IDs; elsewhere the connector puts another name there.
		ids, ok := set["attr:event_id"]
		if !ok {
			return Filter{}, unsupported("TargetUserName without an event ID filter")
		}
		for _, id := range ids {
			if id != "4624" && id != "4625" && id != "4720" {
				return Filter{}, unsupported("TargetUserName with event ID %s", id)
			}
		}
	}
	if ids, ok := set["attr:event_id"]; ok {
		kinds := map[monitor.Kind]bool{}
		acts := map[string]bool{}
		for _, id := range ids {
			ev, known := sigmaWindowsEvents[id]
			if !known {
				return Filter{}, unsupported("event ID %s is not decoded by the Windows connector", id)
			}
			kinds[ev.kind] = true
			for _, a := range ev.actions {
				acts[a] = true
			}
		}
		ks := map[string]bool{}
		for k := range kinds {
			ks[string(k)] = true
		}
		if err := and("kind", sortedKeys(ks)); err != nil {
			return Filter{}, err
		}
		if err := and("action", sortedKeys(acts)); err != nil {
			return Filter{}, err
		}
	}
	for key, vals := range set {
		switch {
		case key == "kind":
			for _, v := range vals {
				f.Kinds = append(f.Kinds, monitor.Kind(v))
			}
		case key == "action":
			f.Actions = vals
		case key == "outcome":
			for _, v := range vals {
				f.Outcomes = append(f.Outcomes, monitor.Outcome(v))
			}
		case key == "user":
			f.Users = vals
		case strings.HasPrefix(key, "attr:"):
			if f.Attrs == nil {
				f.Attrs = map[string][]string{}
			}
			f.Attrs[strings.TrimPrefix(key, "attr:")] = vals
		}
	}
	if suffixes != nil {
		if f.Users != nil {
			return Filter{}, unsupported("exact account and account suffix together")
		}
		f.UserSuffixes = suffixes
	}
	return f, nil
}

func isUserField(f string) bool { return f == "user" || f == "TargetUserName" }

// sigmaKey maps a Sigma field to a GHOST filter key.
func sigmaKey(field string) (string, error) {
	switch field {
	case "kind", "action", "outcome", "user":
		return field, nil
	case "TargetUserName":
		// Only for the events where the Windows connector puts it in
		// "user"; checked by the event ID filter it must come with.
		return "user", nil
	}
	if a, ok := sigmaAttr[field]; ok {
		return "attr:" + a, nil
	}
	if strings.HasPrefix(field, "attrs.") && tokenRE.MatchString(strings.TrimPrefix(field, "attrs.")) {
		return "attr:" + strings.TrimPrefix(field, "attrs."), nil
	}
	return "", unsupported("field %q is not carried by GHOST events", field)
}

// sigmaValues reads a value or a list of values (OR); wildcards and null
// are refused.
func sigmaValues(raw json.RawMessage) ([]string, error) {
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) != nil {
		list = []json.RawMessage{raw}
	}
	if len(list) == 0 || len(list) > maxFilterItems {
		return nil, unsupported("1 to %d values per field", maxFilterItems)
	}
	out := make([]string, 0, len(list))
	for _, v := range list {
		var s string
		var n json.Number
		switch {
		case json.Unmarshal(v, &s) == nil:
		case json.Unmarshal(v, &n) == nil:
			if _, err := strconv.ParseUint(n.String(), 10, 32); err != nil {
				return nil, unsupported("number %s", n)
			}
			s = n.String()
		default:
			return nil, unsupported("value %s", v)
		}
		if s == "" || strings.ContainsAny(s, "*?") {
			return nil, unsupported("empty or wildcard value %q", s)
		}
		out = append(out, s)
	}
	return out, nil
}

func intersect(a, b []string) []string {
	var out []string
	for _, x := range a {
		for _, y := range b {
			if strings.EqualFold(x, y) {
				out = append(out, x)
				break
			}
		}
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
