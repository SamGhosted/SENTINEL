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
	return []Rule{
		{
			ID: "auth.failures.source", Version: 1, Severity: SevMedium, Type: TypeThreshold,
			Title:   "Repeated authentication failures from one address",
			Filter:  Filter{Kinds: auth, Outcomes: failure},
			GroupBy: FieldSrcIP, Threshold: 20, Window: 5 * time.Minute,
		},
		{
			ID: "auth.failures.account", Version: 1, Severity: SevMedium, Type: TypeThreshold,
			Title:   "Repeated authentication failures on one account",
			Filter:  Filter{Kinds: auth, Outcomes: failure},
			GroupBy: FieldUser, Threshold: 10, Window: 5 * time.Minute,
		},
		{
			ID: "auth.many-accounts.source", Version: 1, Severity: SevHigh, Type: TypeDistinct,
			Title:   "Authentication failures on many accounts from one address",
			Filter:  Filter{Kinds: auth, Outcomes: failure},
			GroupBy: FieldSrcIP, Distinct: FieldUser, Threshold: 8, Window: 10 * time.Minute,
		},
		{
			ID: "auth.success-after-failures", Version: 1, Severity: SevHigh, Type: TypeSequence,
			Title:   "Successful authentication right after repeated failures on the same account",
			Filter:  Filter{Kinds: auth, Outcomes: failure},
			Then:    &Filter{Kinds: auth, Outcomes: success},
			GroupBy: FieldUser, Threshold: 5, Window: 10 * time.Minute,
		},
		{
			ID: "network.many-ports.source", Version: 1, Severity: SevMedium, Type: TypeDistinct,
			Title:   "Connections to many ports from one address",
			Filter:  Filter{Kinds: []monitor.Kind{monitor.KindNetwork}},
			GroupBy: FieldSrcIP, Distinct: FieldDstPort, Threshold: 25, Window: time.Minute,
		},
		{
			ID: "audit.trail-cleared", Version: 1, Severity: SevHigh, Type: TypeMatch,
			Title:   "Audit trail cleared or auditing disabled on a monitored host",
			Filter:  Filter{Kinds: []monitor.Kind{monitor.KindConfig, monitor.KindSystem}, Actions: []string{"audit.log.cleared", "audit.policy.disabled"}},
			GroupBy: FieldHost,
		},
		{
			ID: "account.privileged-group-add", Version: 1, Severity: SevMedium, Type: TypeMatch,
			Title: "Account added to a privileged group",
			Filter: Filter{Kinds: []monitor.Kind{monitor.KindConfig}, Actions: []string{"group.member.add"},
				Attrs: map[string][]string{"group": {"administrators", "domain admins", "enterprise admins", "wheel", "sudo", "root"}}},
			GroupBy: FieldHost,
		},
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
