// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// Engine identity in the technique catalogue of the decision point.
const (
	EngineName    = "blue-response"
	EngineVersion = "1"
	// Campaign is the deconfliction campaign of every response request: the
	// administrator records, once per mandate, that the client's team knows
	// GHOST may run defensive responses (world.json "notifications").
	Campaign = "blue-response"
)

// Request parameters set by the planner.
const (
	ParamDuration = "duration_seconds"
	ParamAlert    = "alert"
	ParamRule     = "rule"
	// Release requests (D5): the response lifted, its action and the
	// executor's reference of what was applied.
	ParamReleases       = "releases"
	ParamReleasedAction = "released_action"
	ParamRef            = "ref"
)

// ReleaseTechnique lifts a response applied earlier, before its term
// (palier D5). It modifies the client's system like the response itself:
// L5, through the decision point, and only ever submitted by a person.
const ReleaseTechnique = "response-release"

// ReleaseImpact is shown to approvers of a release.
const ReleaseImpact = "Lifts a containment GHOST applied earlier (an address block, a disabled account, an isolated host) before its term."

// Action is a type of response.
type Action string

const (
	ActionAddressBlock   Action = "address-block"
	ActionSessionRevoke  Action = "session-revoke"
	ActionAccountDisable Action = "account-disable"
	ActionHostIsolate    Action = "host-isolate"
	// ActionEDRIsolate isolates a host through the client's EDR (B25):
	// the order goes to the EDR's API, not to the host.
	ActionEDRIsolate Action = "edr-isolate"
	// ActionDomainBlock blocks the resolution of one domain at the
	// client's DNS resolver (B26).
	ActionDomainBlock Action = "domain-block"
	// ActionPrivilegeRemove removes an account from the privileged group
	// its endpoint names (B24); put back at the term.
	ActionPrivilegeRemove Action = "privilege-remove"
	// ActionFileQuarantine blocks a file by its SHA-256 through the EDR:
	// running processes of it are stopped and copies quarantined (B25).
	ActionFileQuarantine Action = "file-quarantine"
	// ActionKeyDisable disables an API key at the service that issued it,
	// through its gateway's order API (B26).
	ActionKeyDisable Action = "api-key-disable"
	// ActionMailRuleDisable disables a mailbox's inbox rules that forward
	// or redirect mail outside the account's domain (Graph, B26).
	ActionMailRuleDisable Action = "mail-rule-disable"
)

// Mode is how much GHOST does by itself for one playbook entry.
type Mode string

const (
	ModeOff     Mode = "off"
	ModePropose Mode = "propose"
	ModeAuto    Mode = "auto"
)

// Proposal is what GHOST proposes for one type of response: its level, the
// modes the administrator may choose, and its bounds.
type Proposal struct {
	Action      Action             `json:"action"`
	Level       model.Level        `json:"level"`
	Subject     monitor.EntityKind `json:"subject"` // the alert entity the action needs
	Param       string             `json:"param"`   // request parameter carrying it
	OnHost      bool               `json:"on_host"` // applied on the host itself, else on an enforcement asset
	Modes       []Mode             `json:"modes"`
	Default     Mode               `json:"default"`
	MaxDuration time.Duration      `json:"-"`
	Impact      string             `json:"impact"` // shown to approvers (§7)
}

// MaxDuration of any response: containment is temporary.
const MaxDuration = 24 * time.Hour

// Catalog is GHOST's proposal. Every response that modifies a system is L5;
// disabling an account is never offered in auto mode.
func Catalog() []Proposal {
	all := []Mode{ModeOff, ModePropose, ModeAuto}
	return []Proposal{
		{
			Action: ActionAddressBlock, Level: model.L5, Subject: monitor.EntitySrcIP, Param: "address",
			Modes: all, Default: ModePropose, MaxDuration: MaxDuration,
			Impact: "Blocks traffic from one address at the client's enforcement point, for a bounded time; released automatically.",
		},
		{
			Action: ActionSessionRevoke, Level: model.L5, Subject: monitor.EntityUser, Param: "account",
			Modes: all, Default: ModePropose, MaxDuration: MaxDuration,
			Impact: "Ends the open sessions of one account at the client's identity service; the account stays usable.",
		},
		{
			Action: ActionAccountDisable, Level: model.L5, Subject: monitor.EntityUser, Param: "account",
			Modes: []Mode{ModeOff, ModePropose}, Default: ModePropose, MaxDuration: MaxDuration,
			Impact: "Disables one account at the client's identity service for a bounded time; re-enabled automatically.",
		},
		{
			Action: ActionHostIsolate, Level: model.L5, Subject: monitor.EntityHost, Param: "host", OnHost: true,
			Modes: all, Default: ModePropose, MaxDuration: MaxDuration,
			Impact: "Isolates one monitored host from the network, keeping the management channel, for a bounded time.",
		},
		{
			Action: ActionEDRIsolate, Level: model.L5, Subject: monitor.EntityHost, Param: "host",
			Modes: all, Default: ModePropose, MaxDuration: MaxDuration,
			Impact: "Isolates one host through the client's EDR (Microsoft Defender for Endpoint), keeping the EDR's own channel, for a bounded time; released automatically.",
		},
		{
			Action: ActionPrivilegeRemove, Level: model.L5, Subject: monitor.EntityUser, Param: "account",
			Modes: []Mode{ModeOff, ModePropose}, Default: ModePropose, MaxDuration: MaxDuration,
			Impact: "Removes one account from the privileged group named by the administrator, for a bounded time; put back automatically.",
		},
		{
			Action: ActionFileQuarantine, Level: model.L5, Subject: monitor.EntityFile, Param: "sha256",
			Modes: all, Default: ModePropose, MaxDuration: MaxDuration,
			Impact: "Blocks one file everywhere through the client's EDR: its processes are stopped and its copies quarantined, for a bounded time; the block is lifted automatically (quarantined copies are restored by the EDR's console).",
		},
		{
			Action: ActionKeyDisable, Level: model.L5, Subject: monitor.EntityKey, Param: "key_id",
			Modes: []Mode{ModeOff, ModePropose}, Default: ModePropose, MaxDuration: MaxDuration,
			Impact: "Disables one API key at the service that issued it, for a bounded time; re-enabled automatically unless rotated meanwhile.",
		},
		{
			Action: ActionMailRuleDisable, Level: model.L5, Subject: monitor.EntityUser, Param: "account",
			Modes: []Mode{ModeOff, ModePropose}, Default: ModePropose, MaxDuration: MaxDuration,
			Impact: "Disables the inbox rules of one mailbox that forward or redirect mail outside its domain; not re-enabled automatically (a person re-enables a legitimate rule).",
		},
		{
			Action: ActionDomainBlock, Level: model.L5, Subject: monitor.EntityDomain, Param: "domain",
			Modes: all, Default: ModePropose, MaxDuration: MaxDuration,
			Impact: "Stops the client's DNS resolver from resolving one domain (and its subdomains), for a bounded time; released automatically.",
		},
	}
}

func proposal(a Action) (Proposal, bool) {
	for _, p := range Catalog() {
		if p.Action == a {
			return p, true
		}
	}
	return Proposal{}, false
}

func (p Proposal) allows(m Mode) bool {
	for _, x := range p.Modes {
		if x == m {
			return true
		}
	}
	return false
}

// ProposalOf returns GHOST's proposal for action a.
func ProposalOf(a Action) (Proposal, bool) { return proposal(a) }
