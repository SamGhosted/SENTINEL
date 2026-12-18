// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package hunt

import (
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/store"
)

// Templates are starting points an analyst copies, gives an organization
// and saves; they are never run as they are.
func Templates() []Hypothesis {
	return []Hypothesis{
		{
			ID: "rare-processes", Title: "Programs started on few hosts",
			Hypothesis: "A program started on a single host, or only a few times, may be a tool an unauthorized actor brought in.",
			Attack:     []string{"T1105", "T1059"},
			Query:      store.Query{Kinds: []monitor.Kind{monitor.KindProcess}},
			Stack:      []string{"process", "host"}, LookbackHours: 24 * 7,
		},
		{
			ID: "account-sources", Title: "Accounts used from unusual addresses",
			Hypothesis: "An account that authenticates successfully from an address it rarely uses may be in the hands of someone else.",
			Attack:     []string{"T1078"},
			Query:      store.Query{Kinds: []monitor.Kind{monitor.KindAuth}, Outcomes: []monitor.Outcome{monitor.OutcomeSuccess}},
			Stack:      []string{"src_ip", "user"}, LookbackHours: 24 * 14,
		},
		{
			ID: "rare-destination-ports", Title: "Connections to rarely used ports",
			Hypothesis: "Connections to a port the network rarely uses may carry a control channel or a transfer out.",
			Attack:     []string{"T1571", "T1048"},
			Query:      store.Query{Kinds: []monitor.Kind{monitor.KindNetwork}},
			Stack:      []string{"dst_port", "dst_ip"}, LookbackHours: 24 * 3,
		},
		{
			ID: "service-installs", Title: "Services installed",
			Hypothesis: "A service installed outside the usual changes may give an unauthorized actor a lasting foothold.",
			Attack:     []string{"T1543.003"},
			Query:      store.Query{Actions: []string{"service.install"}},
			Stack:      []string{"attr:service", "host"}, LookbackHours: 24 * 30,
		},
		{
			ID: "audit-tampering", Title: "Audit trails cleared or disabled",
			Hypothesis: "Audit trails cleared or auditing disabled may hide other activity: who did it, where, and what happened just before?",
			Attack:     []string{"T1070", "T1685"},
			Query:      store.Query{Actions: []string{"audit.log.cleared", "audit.policy.disabled"}},
			Stack:      []string{"host", "user"}, LookbackHours: 24 * 30,
		},
		{
			ID: "privileged-group-changes", Title: "Additions to privileged groups",
			Hypothesis: "An account added to a privileged group outside the usual administration may be a takeover.",
			Attack:     []string{"T1098"},
			Query:      store.Query{Actions: []string{"group.member.add"}},
			Stack:      []string{"attr:group", "user", "host"}, LookbackHours: 24 * 30,
		},
	}
}
