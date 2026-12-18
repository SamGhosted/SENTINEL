// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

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
	network := []monitor.Kind{monitor.KindNetwork}
	web := []string{"http.request"}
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
		// E4: network behaviour (flows from NetFlow, IPFIX, sFlow, Zeek).
		{
			ID: "network.internal-scan.source", Version: 1, Severity: SevMedium, Type: TypeDistinct,
			Title:   "Internal address reaching many internal addresses (network sweep)",
			Filter:  Filter{Kinds: network, SrcScope: ScopeInternal, DstScope: ScopeInternal},
			GroupBy: FieldSrcIP, Distinct: FieldDstIP, Threshold: 30, Window: 5 * time.Minute,
			Attack: []string{"T1046"},
		},
		{
			ID: "network.new-device.sensor", Version: 1, Severity: SevMedium, Type: TypeNewValue,
			Title:   "New internal address seen by a network sensor",
			Filter:  Filter{Kinds: network, SrcScope: ScopeInternal},
			GroupBy: FieldHost, Distinct: FieldSrcIP, Window: 30 * 24 * time.Hour, Learn: 7 * 24 * time.Hour,
			Attack: []string{"T1200"},
		},
		{
			ID: "network.new-service.host", Version: 1, Severity: SevLow, Type: TypeNewValue,
			Title:   "Internal host answering on a port not seen for it",
			Filter:  Filter{Kinds: network, Outcomes: success, DstScope: ScopeInternal},
			GroupBy: FieldDstIP, Distinct: FieldDstPort, Window: 30 * 24 * time.Hour, Learn: 7 * 24 * time.Hour,
			Attack: []string{"T1543"},
		},
		{
			ID: "network.new-outbound-port.source", Version: 1, Severity: SevLow, Type: TypeNewValue,
			Title:   "Internal address using an outbound port to the Internet not seen for it",
			Filter:  Filter{Kinds: network, SrcScope: ScopeInternal, DstScope: ScopeExternal},
			GroupBy: FieldSrcIP, Distinct: FieldDstPort, Window: 30 * 24 * time.Hour, Learn: 14 * 24 * time.Hour,
			Attack: []string{"T1571"},
		},
		{
			ID: "network.outbound-volume.source", Version: 1, Severity: SevHigh, Type: TypeSpike,
			Title:   "Unusual volume sent to the Internet by an internal address",
			Filter:  Filter{Kinds: network, SrcScope: ScopeInternal, DstScope: ScopeExternal},
			GroupBy: FieldSrcIP, Measure: "bytes", Seasonal: true, Threshold: 500_000_000,
			Window: time.Hour, Learn: 14 * 24 * time.Hour, Sigma: 4,
			Attack: []string{"T1048", "T1041"},
		},
		{
			ID: "auth.off-hours.account", Version: 1, Severity: SevLow, Type: TypeNewValue,
			Title:  "Successful authentication of an account at an hour it is not used",
			Filter: Filter{Kinds: auth, Outcomes: success}, Except: notPeople,
			GroupBy: FieldUser, Distinct: FieldTimeSlot, Window: 30 * 24 * time.Hour, Learn: 14 * 24 * time.Hour,
			Attack: []string{"T1078"},
		},
		{
			ID: "audit.trail-cleared", Version: 1, Severity: SevHigh, Type: TypeMatch,
			Title:   "Audit trail cleared or auditing disabled on a monitored host",
			Filter:  Filter{Kinds: []monitor.Kind{monitor.KindConfig, monitor.KindSystem}, Actions: []string{"audit.log.cleared", "audit.policy.disabled"}},
			GroupBy: FieldHost,
			Attack:  []string{"T1685.005", "T1685.001", "T1685.002"},
		},
		// GHOST agent, antivirus-like function (E8): a file matching a
		// content rule or a known malicious digest, and a change of a
		// watched file.
		// Trust graph (B39): a new break in a deployment's chain (artifact,
		// build, source, SBOM, identity, certificate, owner).
		{
			ID: "trust.chain-break", Version: 1, Severity: SevHigh, Type: TypeMatch,
			Title:   "New break in a deployment's chain of trust",
			Filter:  Filter{Kinds: []monitor.Kind{monitor.KindConfig}, Actions: []string{"trustgraph.break"}},
			GroupBy: FieldHost,
			Attack:  []string{"T1195.002", "T1554"},
		},
		// Quantum readiness (P9 B7): an asset went back to a classical key
		// exchange or lost readiness.
		{
			ID: "crypto.pq-regression", Version: 1, Severity: SevMedium, Type: TypeMatch,
			Title:   "Post-quantum readiness regressed on an asset",
			Filter:  Filter{Kinds: []monitor.Kind{monitor.KindConfig}, Actions: []string{"crypto.pq.regression"}},
			GroupBy: FieldHost,
			Attack:  []string{"T1600"},
		},
		{
			ID: "agent.malware.detected", Version: 1, Severity: SevHigh, Type: TypeMatch,
			Title:   "Malicious file detected by the GHOST agent",
			Filter:  Filter{Kinds: []monitor.Kind{monitor.KindFile}, Actions: []string{"malware.detected"}},
			GroupBy: FieldHost,
			Attack:  []string{"T1204.002", "T1105"},
		},
		{
			ID: "agent.fim.changed", Version: 1, Severity: SevMedium, Type: TypeMatch,
			Title:   "Watched file changed (file integrity)",
			Filter:  Filter{Kinds: []monitor.Kind{monitor.KindFile}, Actions: []string{"fim.changed"}},
			GroupBy: FieldHost,
			Attack:  []string{"T1565.001", "T1543"},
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
		// Websites and online shops (audit AUD-04), from the web server's
		// access log (connect format "webaccess"): the adapter classes the
		// requests that look like an attack; the rules count them.
		{
			ID: "web.attack-requests.source", Version: 1, Severity: SevHigh, Type: TypeThreshold,
			Title: "Web requests carrying attack patterns from one address (traversal, injection, script)",
			Filter: Filter{Kinds: network, Actions: web,
				Attrs: map[string][]string{"web_class": {"traversal", "injection", "script"}}},
			GroupBy: FieldSrcIP, Threshold: 5, Window: 10 * time.Minute,
			Attack: []string{"T1190"},
		},
		{
			ID: "web.scanner.source", Version: 1, Severity: SevMedium, Type: TypeThreshold,
			Title: "Website explored by a vulnerability scanner or for sensitive files",
			Filter: Filter{Kinds: network, Actions: web,
				Attrs: map[string][]string{"web_class": {"scanner", "probe"}}},
			GroupBy: FieldSrcIP, Threshold: 10, Window: 10 * time.Minute,
			Attack: []string{"T1595.002", "T1595.003"},
		},
		{
			ID: "web.admin-login.source", Version: 1, Severity: SevMedium, Type: TypeThreshold,
			Title: "Many requests to the site's administration login from one address",
			Filter: Filter{Kinds: network, Actions: web,
				Attrs: map[string][]string{"web_class": {"admin-login"}, "http_method": {"POST"}}},
			GroupBy: FieldSrcIP, Threshold: 15, Window: 5 * time.Minute,
			Attack: []string{"T1110"},
		},
		{
			ID: "web.server-errors-spike.host", Version: 1, Severity: SevMedium, Type: TypeSpike,
			Title: "Unusual surge of server errors (5xx) on a website",
			Filter: Filter{Kinds: network, Actions: web,
				Attrs: map[string][]string{"http_status_class": {"5xx"}}},
			GroupBy: FieldHost, Threshold: 50, Window: 10 * time.Minute, Learn: 24 * time.Hour, Sigma: 4,
			Attack: []string{"T1499"},
		},
		// Website probes (connect kind "probe"): availability and
		// certificate. The ATT&CK mapping says what such a state exposes
		// to; most outages are failures, not attacks (the explanation says so).
		{
			ID: "web.site-down.host", Version: 1, Severity: SevHigh, Type: TypeThreshold,
			Title:   "Website unreachable or answering with server errors on consecutive checks",
			Filter:  Filter{Kinds: []monitor.Kind{monitor.KindSystem}, Actions: []string{"http.check"}, Outcomes: []monitor.Outcome{monitor.OutcomeFailure}},
			GroupBy: FieldHost, Threshold: 3, Window: 10 * time.Minute,
			Attack: []string{"T1499"},
		},
		{
			ID: "web.page-new-script-domain.host", Version: 1, Severity: SevHigh, Type: TypeNewValue,
			Title:   "A watched page (e.g. the payment page) loads a script from a domain not seen before",
			Filter:  Filter{Kinds: []monitor.Kind{monitor.KindSystem}, Actions: []string{"http.script"}},
			GroupBy: FieldHost, Distinct: FieldDomain, Window: 90 * 24 * time.Hour, Learn: 6 * time.Hour,
			Attack: []string{"T1189", "T1059.007"},
		},
		// Online shop back office (WordPress / WooCommerce, PrestaShop),
		// from the GHOST Monitor extensions (ghost/integrations/).
		{
			ID: "web.cms-admin-created.host", Version: 1, Severity: SevHigh, Type: TypeMatch,
			Title: "A new administrator account was created on the site's back office",
			Filter: Filter{Kinds: []monitor.Kind{monitor.KindConfig}, Actions: []string{"account.privileged-group-add", "account.create"},
				Attrs: map[string][]string{"edr_detection": {"wordpress-new-administrator", "prestashop-new-employee"}}},
			GroupBy: FieldHost,
			Attack:  []string{"T1136", "T1098"},
		},
		{
			ID: "web.cms-extension-installed.host", Version: 1, Severity: SevLow, Type: TypeMatch,
			Title: "A plugin, module or theme was installed or activated on the site",
			Filter: Filter{Kinds: []monitor.Kind{monitor.KindConfig},
				Actions: []string{"plugin.activate", "plugin.install", "module.install", "theme.switch", "theme.install"}},
			GroupBy: FieldHost,
			Attack:  []string{"T1505"},
		},
		{
			ID: "web.certificate.host", Version: 1, Severity: SevMedium, Type: TypeMatch,
			Title: "Website TLS certificate expired, invalid or expiring within 30 days",
			Filter: Filter{Kinds: []monitor.Kind{monitor.KindSystem}, Actions: []string{"http.check"},
				Attrs: map[string][]string{"cert_state": {"soon", "expired", "invalid"}}},
			GroupBy: FieldHost, Cooldown: 24 * time.Hour,
			Attack: []string{"T1557"},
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
