package respond

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Executor names an administrator may choose.
const (
	ExecutorNone      = ""          // executions are refused
	ExecutorSimulated = "simulated" // records orders, changes nothing (laboratory)
)

// Settings are the administrator's choices (world.json "blue.response").
type Settings struct {
	// Responder is the identity GHOST submits responses as. It must be an
	// operator of the mandates concerned (world.json "operators"): the
	// decision point checks it like any requester.
	Responder string `json:"responder"`
	// Executor applies authorized responses: "" (none) or "simulated".
	Executor string `json:"executor,omitempty"`
	// Enforcement names, per response type applied on an enforcement point,
	// the asset identifier of that point (a firewall, an identity service).
	Enforcement map[Action]string `json:"enforcement,omitempty"`
	// Playbook maps detection rules to responses.
	Playbook []Play `json:"playbook,omitempty"`
}

// Play is one playbook entry.
type Play struct {
	Rule            string `json:"rule"`
	Action          Action `json:"action"`
	Mode            Mode   `json:"mode"`
	DurationMinutes int    `json:"duration_minutes,omitempty"` // default 60
}

// DefaultDuration of a response when the playbook gives none.
const DefaultDuration = time.Hour

const maxPlays = 256

var ruleRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Validate checks the settings against GHOST's proposal and the detection
// rules in use, and returns them normalized. Anything unknown, duplicated,
// out of bounds or not offered by GHOST is refused.
func (s Settings) Validate(knownRules map[string]bool) (Settings, error) {
	out := Settings{Executor: s.Executor, Enforcement: map[Action]string{}}
	n, ok := policy.NormalizeSubject(s.Responder)
	if !ok {
		return Settings{}, errors.New("respond: responder must be a valid identity (printable ASCII, no space)")
	}
	out.Responder = n
	if s.Executor != ExecutorNone && s.Executor != ExecutorSimulated {
		return Settings{}, fmt.Errorf("respond: unknown executor %q", s.Executor)
	}
	for a, ident := range s.Enforcement {
		p, ok := proposal(a)
		if !ok || p.OnHost {
			return Settings{}, fmt.Errorf("respond: no enforcement point for %q", a)
		}
		t, err := policy.NormalizeTarget(ident)
		if err != nil || strings.Contains(t, "/") {
			return Settings{}, fmt.Errorf("respond: enforcement point of %q must be one asset identifier", a)
		}
		out.Enforcement[a] = t
	}
	if len(s.Playbook) > maxPlays {
		return Settings{}, errors.New("respond: playbook too large")
	}
	seen := map[string]bool{}
	for _, p := range s.Playbook {
		prop, ok := proposal(p.Action)
		switch {
		case !ok:
			return Settings{}, fmt.Errorf("respond: unknown response %q", p.Action)
		case !ruleRE.MatchString(p.Rule) || !knownRules[p.Rule]:
			return Settings{}, fmt.Errorf("respond: playbook names an unknown detection rule %q", p.Rule)
		case !prop.allows(p.Mode):
			return Settings{}, fmt.Errorf("respond: mode %q is not offered for %q (offered: %v)", p.Mode, p.Action, prop.Modes)
		case p.DurationMinutes < 0 || time.Duration(p.DurationMinutes)*time.Minute > prop.MaxDuration:
			return Settings{}, fmt.Errorf("respond: duration of %q must be between 1 and %d minutes", p.Action, int(prop.MaxDuration/time.Minute))
		case !prop.OnHost && out.Enforcement[p.Action] == "" && p.Mode != ModeOff:
			return Settings{}, fmt.Errorf("respond: %q needs an enforcement point", p.Action)
		}
		k := p.Rule + "\x00" + string(p.Action)
		if seen[k] {
			return Settings{}, fmt.Errorf("respond: %q -> %q declared twice", p.Rule, p.Action)
		}
		seen[k] = true
		if p.DurationMinutes == 0 {
			p.DurationMinutes = int(DefaultDuration / time.Minute)
		}
		out.Playbook = append(out.Playbook, p)
	}
	return out, nil
}
