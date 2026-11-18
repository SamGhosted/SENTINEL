package detect

import (
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// SaturationRule is the engine's own rule: it fires when live detection
// state had to be evicted or an alert could not be queued.
const SaturationRule = "ghost.detect.saturation"

// Builtin returns the versioned catalogue of built-in rules. A change to a
// rule's logic or default bounds must raise its Version: alerts record it.
func Builtin() []Rule {
	auth := []monitor.Kind{monitor.KindAuth}
	failure := []monitor.Outcome{monitor.OutcomeFailure}
	success := []monitor.Outcome{monitor.OutcomeSuccess}
	// notPeople exempts accounts that are not people from the rules that
	// reason about one person's accounts (see NonPersonAccounts).
	notPeople := NonPersonAccounts()
	return []Rule{
		{
			ID: "auth.failures.source", Version: 1, Severity: SevMedium, Type: TypeThreshold,
			Title:   "Repeated authentication failures from one address",
			Filter:  Filter{Kinds: auth, Outcomes: failure},
			GroupBy: FieldSrcIP, Threshold: 20, Window: 5 * time.Minute,
			Attack: []string{"T1110", "T1110.001"},
		},
		{
			ID: "auth.failures.account", Version: 2, Severity: SevMedium, Type: TypeThreshold,
			Title:  "Repeated authentication failures on one account",
			Filter: Filter{Kinds: auth, Outcomes: failure}, Except: notPeople,
			GroupBy: FieldUser, Threshold: 10, Window: 5 * time.Minute,
			Attack: []string{"T1110.001"},
		},
		{
			ID: "auth.many-accounts.source", Version: 2, Severity: SevHigh, Type: TypeDistinct,
			Title:  "Authentication failures on many accounts from one address",
			Filter: Filter{Kinds: auth, Outcomes: failure}, Except: notPeople,
			GroupBy: FieldSrcIP, Distinct: FieldUser, Threshold: 8, Window: 10 * time.Minute,
			Attack: []string{"T1110.003", "T1110.004"},
		},
		{
			ID: "auth.success-after-failures", Version: 2, Severity: SevHigh, Type: TypeSequence,
			Title:  "Successful authentication right after repeated failures on the same account",
			Filter: Filter{Kinds: auth, Outcomes: failure},
			Then:   &Filter{Kinds: auth, Outcomes: success}, Except: notPeople,
			GroupBy: FieldUser, Threshold: 5, Window: 10 * time.Minute,
			Attack: []string{"T1110", "T1078"},
		},
		{
			ID: "network.many-ports.source", Version: 1, Severity: SevMedium, Type: TypeDistinct,
			Title:   "Connections to many ports from one address",
			Filter:  Filter{Kinds: []monitor.Kind{monitor.KindNetwork}},
			GroupBy: FieldSrcIP, Distinct: FieldDstPort, Threshold: 25, Window: time.Minute,
			Attack: []string{"T1046"},
		},
		{
			ID: "audit.trail-cleared", Version: 1, Severity: SevHigh, Type: TypeMatch,
			Title:   "Audit trail cleared or auditing disabled on a monitored host",
			Filter:  Filter{Kinds: []monitor.Kind{monitor.KindConfig, monitor.KindSystem}, Actions: []string{"audit.log.cleared", "audit.policy.disabled"}},
			GroupBy: FieldHost,
			Attack:  []string{"T1070.001", "T1562.002", "T1562.008"},
		},
		{
			ID: "account.privileged-group-add", Version: 1, Severity: SevMedium, Type: TypeMatch,
			Title: "Account added to a privileged group",
			Filter: Filter{Kinds: []monitor.Kind{monitor.KindConfig}, Actions: []string{"group.member.add"},
				Attrs: map[string][]string{"group": {"administrators", "domain admins", "enterprise admins", "wheel", "sudo", "root"}}},
			GroupBy: FieldHost,
			Attack:  []string{"T1098"},
		},
		{
			// Many files changed in a short time on one host: the shape of a
			// mass encryption (§10.1 of the November 2026 report, scenario 3).
			ID: "file.mass-change.host", Version: 1, Severity: SevCritical, Type: TypeThreshold,
			Title:   "Mass file changes on one host (possible encryption for impact)",
			Filter:  Filter{Kinds: []monitor.Kind{monitor.KindFile}, Actions: []string{"file.update", "file.write", "file.rename", "file.delete"}},
			GroupBy: FieldHost, Threshold: 200, Window: time.Minute,
			Attack: []string{"T1486", "T1485"},
		},
		// Behavioural rules (D3): they learn each entity before alerting.
		{
			ID: "auth.new-source.account", Version: 2, Severity: SevLow, Type: TypeNewValue,
			Title:  "Successful authentication of an account from an address not seen for it",
			Filter: Filter{Kinds: auth, Outcomes: success}, Except: notPeople,
			GroupBy: FieldUser, Distinct: FieldSrcIP, Window: 30 * 24 * time.Hour, Learn: 7 * 24 * time.Hour,
			Attack: []string{"T1078"},
		},
		{
			ID: "auth.new-host.account", Version: 2, Severity: SevLow, Type: TypeNewValue,
			Title:  "Successful authentication of an account on a host it did not use",
			Filter: Filter{Kinds: auth, Outcomes: success}, Except: notPeople,
			GroupBy: FieldUser, Distinct: FieldHost, Window: 30 * 24 * time.Hour, Learn: 7 * 24 * time.Hour,
			Attack: []string{"T1021", "T1078"},
		},
		{
			ID: "auth.failures-spike.host", Version: 1, Severity: SevMedium, Type: TypeSpike,
			Title:   "Unusual surge of authentication failures on a host",
			Filter:  Filter{Kinds: auth, Outcomes: failure},
			GroupBy: FieldHost, Threshold: 30, Window: 10 * time.Minute, Learn: 24 * time.Hour, Sigma: 4,
			Attack: []string{"T1110"},
		},
	}
}

// NonPersonAccounts is the exclusion of the built-in rules that reason about
// a person's account (failures on one account, many accounts from one
// address, success after failures, a new address or host for an account).
//
// Machine accounts (their name ends in "$") and the system pseudo-accounts
// authenticate constantly, from and to many hosts, and are the main source of
// false alerts of these rules on a Windows domain: a domain controller sees
// every workstation's machine account log on from a new address, a stale
// machine password fails over and over, "ANONYMOUS LOGON" fails on every
// scan. None of them can be guessed like a person's password (machine
// passwords are long and random), so the guessing and the stolen-credential
// patterns do not apply to them.
//
// The exclusion is deliberately NOT applied to "auth.failures.source": an
// address that fails twenty times is reported whatever account names it
// tries, so an attacker cannot hide behind a name ending in "$". It is also
// not applied to "audit.trail-cleared" or "account.privileged-group-add".
// An administrator who wants the unrefined rules back sets clear_except in
// the rule's tuning.
func NonPersonAccounts() *Filter {
	return &Filter{
		Kinds:        []monitor.Kind{monitor.KindAuth},
		UserSuffixes: []string{"$"},
		Users:        []string{"anonymous logon", "system", "local service", "network service"},
	}
}

func saturationRule() Rule {
	return Rule{
		ID: SaturationRule, Version: 1, Severity: SevHigh, Type: TypeMatch,
		Title:   "Detection under pressure: live state evicted or alerts not queued",
		Filter:  Filter{Kinds: []monitor.Kind{monitor.KindSystem}},
		GroupBy: FieldHost, Cooldown: DefaultCooldown,
	}
}
