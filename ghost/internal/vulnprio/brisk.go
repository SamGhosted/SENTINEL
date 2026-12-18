// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package vulnprio

import "fmt"

// Business risk (B-Risk, E31): a transparent score that puts a weakness in
// the context of what the asset is worth to the organisation, so a critical
// CVE on a test server does not outrank a medium one on the payroll system.
//
// It is an ESTIMATE, not a measurement. The euro band is an order of
// magnitude derived from the asset's declared profile, meant to help
// prioritise, never to be quoted as an exact loss figure.

// DataClass is the most sensitive data an asset holds, declared by the
// administrator in the asset inventory.
const (
	DataPersonal  = "personal"  // personal data (GDPR): a breach is notifiable
	DataFinancial = "financial" // payment or accounting data
	DataInternal  = "internal"  // internal, no personal or financial data
	DataPublic    = "public"    // nothing sensitive
)

// BusinessProfile is what the administrator declares about an asset's value.
type BusinessProfile struct {
	Criticality string // CriticalityHigh, "" (normal) or CriticalityLow
	DataClass   string // DataPersonal, DataFinancial, DataInternal, DataPublic
	// Exposed overrides the network-seen flag when the administrator knows
	// the asset faces the Internet.
	InternetFacing bool
}

// criticalityWeight and dataWeight turn the declared profile into points.
func criticalityWeight(c string) int {
	switch c {
	case CriticalityHigh:
		return 40
	case CriticalityLow:
		return 10
	}
	return 25
}

func dataWeight(d string) int {
	switch d {
	case DataPersonal, DataFinancial:
		return 30
	case DataInternal:
		return 15
	}
	return 5
}

// BusinessRisk combines the weakness's own urgency (its priority and
// exploitation signals) with the asset's business profile into a 0..100
// score and an impact band. Pure and deterministic.
func BusinessRisk(it Item, p BusinessProfile) (score int, band, note string) {
	// Weakness urgency, 0..30.
	urg := map[string]int{P1: 30, P2: 22, P3: 12, P4: 4}[it.Priority]
	// Exposure, 0..... Internet-facing weighs more than merely reachable.
	exp := 0
	if p.InternetFacing {
		exp = 20
	} else if it.Exposed {
		exp = 10
	}
	// Composition: urgency (0-30) + criticality (10-40) + data (5-30) +
	// exposure (0-20), clamped to 100.
	score = urg + criticalityWeight(p.Criticality) + dataWeight(p.DataClass) + exp
	if score > 100 {
		score = 100
	}
	switch {
	case score >= 80:
		band, note = "critique", "impact majeur possible (indisponibilité, fuite de données notifiable, perte financière de premier ordre)"
	case score >= 60:
		band, note = "élevé", "impact important possible sur l'activité ou les données"
	case score >= 40:
		band, note = "moyen", "impact modéré, à corriger dans les délais habituels"
	default:
		band, note = "faible", "impact limité au regard de la valeur de l'actif"
	}
	if p.DataClass == DataPersonal && score >= 60 {
		note += " ; données personnelles : une violation est notifiable (RGPD, 72 h)"
	}
	return score, band, note
}

// BusinessRiskLabel is a short human string for a report line.
func BusinessRiskLabel(score int, band string) string {
	return fmt.Sprintf("risque métier %d/100 (%s)", score, band)
}
