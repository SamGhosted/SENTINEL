// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package netmap

import (
	"fmt"
	"strings"
)

// RenderText is the readable form of a map: one block per device.
func RenderText(m Map) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	w("GHOST network map (%s), range %s, generated %s\n", m.Format, m.Range, m.GeneratedAt)
	w("%d device(s), %d service(s); %d discovery request(s), %d fingerprint request(s); complete: %v\n\n",
		m.Stats.Devices, m.Stats.Services, m.Stats.DiscoveryChunks, m.Stats.Fingerprinted, m.Complete)
	for _, d := range m.Devices {
		w("%s  [%s]  %s (%s)\n", d.Address, d.State, d.Type, d.TypeConfidence)
		for _, s := range d.Services {
			line := fmt.Sprintf("  %d/%s %s (%s, %s)", s.Port, s.Protocol, s.Service, s.Confidence, s.Basis)
			if s.Version != "" {
				line += " version " + s.Version
			}
			if s.Banner != "" {
				line += " banner \"" + s.Banner + "\""
			}
			if s.TLS != nil {
				line += " tls " + s.TLS.Version
				if s.TLS.Subject != "" {
					line += " subject " + s.TLS.Subject
				}
			}
			w("%s\n", line)
		}
		for _, h := range d.OSHints {
			w("  os hint: %s (%s, %s)\n", h.OS, h.Source, h.Confidence)
		}
		if len(d.TypeBasis) > 0 {
			w("  type basis: %s\n", strings.Join(d.TypeBasis, "; "))
		}
	}
	if len(m.Relations) > 0 {
		w("\nRelations:\n")
		for _, r := range m.Relations {
			w("  %s: %s\n", r.Kind, strings.Join(r.Members, ", "))
		}
	}
	w("\nLimits:\n")
	for _, l := range m.Limits {
		w("  - %s\n", l)
	}
	return b.String()
}
