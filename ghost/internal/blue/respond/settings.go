// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Executor names an administrator may choose.
const (
	ExecutorNone      = ""          // executions are refused
	ExecutorSimulated = "simulated" // records orders, changes nothing (laboratory)
	// ExecutorAPI ("api", api.go): the client's enforcement APIs.
)

// Settings are the administrator's choices (world.json "blue.response").
type Settings struct {
	// Responder is the identity GHOST submits responses as. It must be an
	// operator of the mandates concerned (world.json "operators"): the
	// decision point checks it like any requester.
	Responder string `json:"responder"`
	// Executor applies authorized responses: "" (none), "simulated", or
	// "api" (the client's enforcement APIs, palier D5).
	Executor string `json:"executor,omitempty"`
	// Endpoints are the enforcement APIs of the "api" executor, per
	// response type (their tokens come from the environment, TokenEnv).
	Endpoints map[Action]Endpoint `json:"endpoints,omitempty"`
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
	// Criticality classes hosts (asset identifiers) by what a response may
	// do on them (§4.4 of the November 2026 report: a domain controller, a
	// production server, a medical or industrial device do not behave like
	// a workstation). It applies to the responses applied on the host
	// itself (isolation): addresses and accounts are governed by Protected.
	Criticality Criticality `json:"criticality,omitempty"`
	// WaveSize (B23) bounds the responses of one type in force at once
	// (0: no bound): a mass containment is deployed in waves.
	WaveSize int `json:"wave_size,omitempty"`

	endpoints map[Action]endpoint
}

// Host classes.
const (
	ClassStandard = ""         // a workstation: the playbook applies as written
	ClassCritical = "critical" // domain controller, production: never automatic, a human submits
	ClassFragile  = "fragile"  // medical or industrial device: no response on the host at all
)

// Criticality lists the critical and fragile hosts.
type Criticality struct {
	Critical []string `json:"critical,omitempty"`
	Fragile  []string `json:"fragile,omitempty"`
}

// hostClass returns the class of a host (asset identifier).
func (s Settings) hostClass(host string) string {
	for _, h := range s.Criticality.Fragile {
		if h == host {
			return ClassFragile
		}
	}
	for _, h := range s.Criticality.Critical {
		if h == host {
			return ClassCritical
		}
	}
	return ClassStandard
}

// Protected is the administrator's list of subjects no response acts on.
type Protected struct {
	// Addresses are IP addresses or prefixes (CIDR).
	Addresses []string `json:"addresses,omitempty"`
	// Accounts are compared without regard to case.
	Accounts []string `json:"accounts,omitempty"`
	// Hosts are asset identifiers.
	Hosts []string `json:"hosts,omitempty"`
	// Domains are DNS names: no domain-block reaches them, their
	// subdomains, nor a parent whose block would cover them (B26).
	Domains []string `json:"domains,omitempty"`

	prefixes []netip.Prefix
}

const maxProtected = 1024

// Play is one playbook entry.
type Play struct {
	Rule            string `json:"rule"`
	Action          Action `json:"action"`
	Mode            Mode   `json:"mode"`
	DurationMinutes int    `json:"duration_minutes,omitempty"` // default 60
	// After chains the entry (palier D5): it is planned only once the
	// response After of the same alert was applied. Empty: planned with
	// the alert.
	After Action `json:"after,omitempty"`
	// MinSeverity skips alerts below it (info, low, medium, high,
	// critical). Empty: every alert of the rule.
	MinSeverity string `json:"min_severity,omitempty"`
}

// DefaultDuration of a response when the playbook gives none.
const DefaultDuration = time.Hour

const maxPlays = 256

var ruleRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Validate checks the settings against GHOST's proposal and the detection
// rules in use, and returns them normalized. Anything unknown, duplicated,
// out of bounds or not offered by GHOST is refused.
func (s Settings) Validate(knownRules map[string]bool) (Settings, error) {
	if s.WaveSize < 0 || s.WaveSize > 1000 {
		return Settings{}, errors.New("respond: wave_size must be between 0 and 1000")
	}
	out := Settings{WaveSize: s.WaveSize, Executor: s.Executor, Enforcement: map[Action]string{}, Endpoints: map[Action]Endpoint{}, endpoints: map[Action]endpoint{}}
	n, ok := policy.NormalizeSubject(s.Responder)
	if !ok {
		return Settings{}, errors.New("respond: responder must be a valid identity (printable ASCII, no space)")
	}
	out.Responder = n
	if s.Executor != ExecutorNone && s.Executor != ExecutorSimulated && s.Executor != ExecutorAPI {
		return Settings{}, fmt.Errorf("respond: unknown executor %q", s.Executor)
	}
	if s.Executor != ExecutorAPI && len(s.Endpoints) > 0 {
		return Settings{}, errors.New("respond: endpoints are only used by the api executor")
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
		if p.MinSeverity != "" {
			if _, err := detect.ParseSeverity(p.MinSeverity); err != nil {
				return Settings{}, fmt.Errorf("respond: %q -> %q: %w", p.Rule, p.Action, err)
			}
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
	if err := checkChains(out.Playbook); err != nil {
		return Settings{}, err
	}
	for a, e := range s.Endpoints {
		p, ok := proposal(a)
		if !ok {
			return Settings{}, fmt.Errorf("respond: endpoint for unknown response %q", a)
		}
		enforce := ""
		if !p.OnHost {
			enforce = out.Enforcement[a]
		}
		ep, err := parseEndpoint(e, enforce)
		if err != nil {
			return Settings{}, fmt.Errorf("respond: endpoint of %q: %w", a, err)
		}
		if ep.proto == ProtocolLDAP && a != ActionAccountDisable && a != ActionPrivilegeRemove {
			return Settings{}, fmt.Errorf("respond: endpoint of %q: Active Directory applies account-disable and privilege-remove", a)
		}
		if (a == ActionPrivilegeRemove) != (ep.group != "") {
			return Settings{}, fmt.Errorf("respond: endpoint of %q: privilege-remove needs the group, and only it takes one", a)
		}
		if a == ActionPrivilegeRemove && ep.proto != ProtocolGraph && ep.proto != ProtocolLDAP {
			return Settings{}, fmt.Errorf("respond: privilege-remove is applied through graph or ldap")
		}
		if (ep.proto == ProtocolDefender) != (a == ActionEDRIsolate || a == ActionFileQuarantine) {
			return Settings{}, fmt.Errorf("respond: endpoint of %q: Defender for Endpoint applies edr-isolate and file-quarantine, and they need it", a)
		}
		if ep.proto == ProtocolGraph && !graphActions[a] {
			return Settings{}, fmt.Errorf("respond: endpoint of %q: Microsoft Graph applies session-revoke, account-disable and privilege-remove", a)
		}
		if len(e.CAFile) > 4096 {
			return Settings{}, fmt.Errorf("respond: endpoint of %q: CA file path too long", a)
		}
		out.Endpoints[a], out.endpoints[a] = e, ep
	}
	if s.Executor == ExecutorAPI {
		for _, p := range out.Playbook {
			if p.Mode != ModeOff && out.Endpoints[p.Action].URL == "" {
				return Settings{}, fmt.Errorf("respond: the api executor needs an endpoint for %q", p.Action)
			}
		}
	}
	prot, err := s.Protected.validate()
	if err != nil {
		return Settings{}, err
	}
	out.Protected = prot
	if len(s.Criticality.Critical) > maxProtected || len(s.Criticality.Fragile) > maxProtected {
		return Settings{}, fmt.Errorf("respond: at most %d critical and %d fragile hosts", maxProtected, maxProtected)
	}
	classed := map[string]bool{}
	for _, list := range []struct {
		hosts []string
		dst   *[]string
	}{{s.Criticality.Fragile, &out.Criticality.Fragile}, {s.Criticality.Critical, &out.Criticality.Critical}} {
		for _, h := range list.hosts {
			t, err := policy.NormalizeTarget(h)
			if err != nil || strings.Contains(t, "/") || classed[t] {
				return Settings{}, fmt.Errorf("respond: criticality: %q must be one asset identifier, listed once", h)
			}
			classed[t] = true
			*list.dst = append(*list.dst, t)
		}
	}
	return out, nil
}

// checkChains: a chained entry follows another active entry of the same
// rule, and no chain loops.
func checkChains(plays []Play) error {
	byRule := map[string]map[Action]Play{}
	for _, p := range plays {
		if byRule[p.Rule] == nil {
			byRule[p.Rule] = map[Action]Play{}
		}
		byRule[p.Rule][p.Action] = p
	}
	for _, p := range plays {
		if p.After == "" {
			continue
		}
		parent, ok := byRule[p.Rule][p.After]
		if !ok || parent.Mode == ModeOff || p.After == p.Action {
			return fmt.Errorf("respond: %q -> %q follows %q, which is not another active entry of the rule", p.Rule, p.Action, p.After)
		}
		seen := map[Action]bool{p.Action: true}
		for cur := parent; cur.After != ""; cur = byRule[p.Rule][cur.After] {
			if seen[cur.Action] {
				return fmt.Errorf("respond: the chain of %q loops", p.Rule)
			}
			seen[cur.Action] = true
		}
	}
	return nil
}

func (p Protected) validate() (Protected, error) {
	if len(p.Addresses) > maxProtected || len(p.Accounts) > maxProtected || len(p.Hosts) > maxProtected || len(p.Domains) > maxProtected {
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
	for _, d := range p.Domains {
		n, ok := checkDomain(d)
		if !ok {
			return Protected{}, fmt.Errorf("respond: protected domain %q is not a valid DNS name", d)
		}
		out.Domains = append(out.Domains, n)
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
	case "domain":
		for _, d := range s.Protected.Domains {
			if subject == d || strings.HasSuffix(subject, "."+d) || strings.HasSuffix(d, "."+subject) {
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
