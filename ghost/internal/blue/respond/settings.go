package respond

import (
	"errors"
	"fmt"
	"net/netip"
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
	// Protected lists what no response may ever act on, whatever an alert
	// says (alerts come from observed, possibly forged, data): the
	// administrator's own addresses, accounts and hosts. The enforcement
	// points are always protected from isolation.
	Protected Protected `json:"protected,omitempty"`
}

// Protected is the administrator's list of subjects no response acts on.
type Protected struct {
	// Addresses are IP addresses or prefixes (CIDR).
	Addresses []string `json:"addresses,omitempty"`
	// Accounts are compared without regard to case.
	Accounts []string `json:"accounts,omitempty"`
	// Hosts are asset identifiers.
	Hosts []string `json:"hosts,omitempty"`

	prefixes []netip.Prefix
}

const maxProtected = 1024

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
	prot, err := s.Protected.validate()
	if err != nil {
		return Settings{}, err
	}
	out.Protected = prot
	return out, nil
}

func (p Protected) validate() (Protected, error) {
	if len(p.Addresses) > maxProtected || len(p.Accounts) > maxProtected || len(p.Hosts) > maxProtected {
		return Protected{}, fmt.Errorf("respond: at most %d protected entries of each kind", maxProtected)
	}
	var out Protected
	for _, a := range p.Addresses {
		pfx, err := netip.ParsePrefix(a)
		if err != nil {
			ip, aerr := netip.ParseAddr(a)
			if aerr != nil || ip.Zone() != "" {
				return Protected{}, fmt.Errorf("respond: protected address %q is not an address or a prefix", a)
			}
			ip = ip.Unmap()
			pfx = netip.PrefixFrom(ip, ip.BitLen())
		}
		if pfx.Addr().Is4In6() {
			if pfx.Bits() < 96 {
				return Protected{}, fmt.Errorf("respond: protected prefix %q mixes address families", a)
			}
			pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
		}
		pfx = pfx.Masked()
		out.prefixes = append(out.prefixes, pfx)
		out.Addresses = append(out.Addresses, pfx.String())
	}
	for _, a := range p.Accounts {
		n, ok := checkAccount(a)
		if !ok {
			return Protected{}, fmt.Errorf("respond: protected account %q is not a valid account", a)
		}
		out.Accounts = append(out.Accounts, n)
	}
	for _, h := range p.Hosts {
		n, ok := checkHost(h)
		if !ok {
			return Protected{}, fmt.Errorf("respond: protected host %q must be one asset identifier", h)
		}
		out.Hosts = append(out.Hosts, n)
	}
	return out, nil
}

// protects reports whether a response of p on subject (already normalized
// by checkSubject) is forbidden by the administrator's protected list, or
// would isolate one of the enforcement points.
func (s Settings) protects(p Proposal, subject string) bool {
	switch p.Param {
	case "address":
		ip, err := netip.ParseAddr(subject)
		if err != nil {
			return true
		}
		for _, pfx := range s.Protected.prefixes {
			if pfx.Contains(ip) {
				return true
			}
		}
	case "account":
		for _, a := range s.Protected.Accounts {
			if strings.EqualFold(a, subject) {
				return true
			}
		}
	case "host":
		for _, h := range s.Protected.Hosts {
			if h == subject {
				return true
			}
		}
		for _, e := range s.Enforcement {
			if e == subject {
				return true
			}
		}
	default:
		return true
	}
	return false
}

// allowed returns the playbook entry that allows a response of action a for
// detection rule, if the administrator enabled one (mode other than off).
func (s Settings) allowed(rule string, a Action) (Play, bool) {
	for _, p := range s.Playbook {
		if p.Rule == rule && p.Action == a && p.Mode != ModeOff {
			return p, true
		}
	}
	return Play{}, false
}
