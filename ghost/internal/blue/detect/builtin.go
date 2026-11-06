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
			Attack: []string{"T1110", "T1110.001"},
		},
		{
			ID: "auth.failures.account", Version: 1, Severity: SevMedium, Type: TypeThreshold,
			Title:   "Repeated authentication failures on one account",
			Filter:  Filter{Kinds: auth, Outcomes: failure},
			GroupBy: FieldUser, Threshold: 10, Window: 5 * time.Minute,
			Attack: []string{"T1110.001"},
		},
		{
			ID: "auth.many-accounts.source", Version: 1, Severity: SevHigh, Type: TypeDistinct,
			Title:   "Authentication failures on many accounts from one address",
			Filter:  Filter{Kinds: auth, Outcomes: failure},
			GroupBy: FieldSrcIP, Distinct: FieldUser, Threshold: 8, Window: 10 * time.Minute,
			Attack: []string{"T1110.003", "T1110.004"},
		},
		{
			ID: "auth.success-after-failures", Version: 1, Severity: SevHigh, Type: TypeSequence,
			Title:   "Successful authentication right after repeated failures on the same account",
			Filter:  Filter{Kinds: auth, Outcomes: failure},
			Then:    &Filter{Kinds: auth, Outcomes: success},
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
		// Behavioural rules (D3): they learn each entity before alerting.
		{
			ID: "auth.new-source.account", Version: 1, Severity: SevLow, Type: TypeNewValue,
			Title:   "Successful authentication of an account from an address not seen for it",
			Filter:  Filter{Kinds: auth, Outcomes: success},
			GroupBy: FieldUser, Distinct: FieldSrcIP, Window: 30 * 24 * time.Hour, Learn: 7 * 24 * time.Hour,
			Attack: []string{"T1078"},
		},
		{
			ID: "auth.new-host.account", Version: 1, Severity: SevLow, Type: TypeNewValue,
			Title:   "Successful authentication of an account on a host it did not use",
			Filter:  Filter{Kinds: auth, Outcomes: success},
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

func saturationRule() Rule {
	return Rule{
		ID: SaturationRule, Version: 1, Severity: SevHigh, Type: TypeMatch,
		Title:   "Detection under pressure: live state evicted or alerts not queued",
		Filter:  Filter{Kinds: []monitor.Kind{monitor.KindSystem}},
		GroupBy: FieldHost, Cooldown: DefaultCooldown,
	}
}
