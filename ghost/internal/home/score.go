// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package home

// Facts is what the score is computed from.
type Facts struct {
	OpenIncidents   map[string]int // by severity
	UnknownDevices  int
	RiskyForwarding int
	ExploitedVulns  int
	DNSFilter       bool // the home uses GHOST's DNS filter
	PCProtected     *bool
	Watched         bool // at least one scan or observation happened
}

// Score gives the home a mark out of 10 and the reasons that lowered it,
// in the order they cost.
func Score(f Facts) (int, []string) {
	if !f.Watched {
		return -1, []string{"aucune analyse encore : cliquez « Analyser mon réseau »"}
	}
	s := 10.0
	var why []string
	lose := func(n float64, reason string) {
		if n > 0 {
			s -= n
			why = append(why, reason)
		}
	}
	lose(4*float64(f.OpenIncidents["critical"]), "incident critique en cours")
	lose(2*float64(f.OpenIncidents["high"]), "incident important en cours")
	lose(minf(3, 1.5*float64(f.ExploitedVulns)), "appareil avec une faille exploitée")
	lose(minf(3, 1.5*float64(f.RiskyForwarding)), "appareil accessible depuis Internet")
	lose(minf(2, 0.5*float64(f.UnknownDevices)), "appareil non identifié")
	if f.PCProtected != nil && !*f.PCProtected {
		lose(2, "ordinateur sans protection active")
	}
	if !f.DNSFilter {
		lose(1, "filtre des sites dangereux non activé")
	}
	if s < 0 {
		s = 0
	}
	return int(s + 0.5), why
}

func minf(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
