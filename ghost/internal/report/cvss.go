// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package report

import (
	"fmt"
	"math"
	"strings"
)

// CVSS v3.1 base-score computation from a vector string, implemented from the
// published specification (no external dependency, deterministic). Only the
// base metrics are used; temporal and environmental metrics are ignored if
// present. A finding may carry a vector so the report states a precise score;
// without one, the report falls back to the finding's qualitative severity.

// cvssBase holds the eight base metrics.
type cvssBase struct {
	av, ac, pr, ui string
	scope          string
	c, i, a        string
}

var cvssWeights = map[string]map[string]float64{
	"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
	"AC": {"L": 0.77, "H": 0.44},
	"UI": {"N": 0.85, "R": 0.62},
	"C":  {"H": 0.56, "L": 0.22, "N": 0.00},
	"I":  {"H": 0.56, "L": 0.22, "N": 0.00},
	"A":  {"H": 0.56, "L": 0.22, "N": 0.00},
}

// prWeight depends on scope (PR is read differently when the scope changes).
func prWeight(pr, scope string) (float64, bool) {
	switch pr {
	case "N":
		return 0.85, true
	case "L":
		if scope == "C" {
			return 0.68, true
		}
		return 0.62, true
	case "H":
		if scope == "C" {
			return 0.50, true
		}
		return 0.27, true
	}
	return 0, false
}

// ParseCVSS validates a CVSS v3.0/3.1 base vector and returns its base score
// (0.0–10.0) and qualitative rating. It errors on a malformed or incomplete
// base vector.
func ParseCVSS(vector string) (score float64, rating string, err error) {
	v := strings.TrimSpace(vector)
	fields := strings.Split(v, "/")
	if len(fields) == 0 || (fields[0] != "CVSS:3.1" && fields[0] != "CVSS:3.0") {
		return 0, "", fmt.Errorf("report: CVSS vector must start with CVSS:3.1 or CVSS:3.0")
	}
	var b cvssBase
	seen := map[string]bool{}
	for _, f := range fields[1:] {
		k, val, ok := strings.Cut(f, ":")
		if !ok || val == "" {
			return 0, "", fmt.Errorf("report: malformed CVSS metric %q", f)
		}
		switch k {
		case "AV":
			b.av = val
		case "AC":
			b.ac = val
		case "PR":
			b.pr = val
		case "UI":
			b.ui = val
		case "S":
			b.scope = val
		case "C":
			b.c = val
		case "I":
			b.i = val
		case "A":
			b.a = val
		default:
			continue // temporal / environmental / unknown: ignored for the base score
		}
		seen[k] = true
	}
	for _, k := range []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"} {
		if !seen[k] {
			return 0, "", fmt.Errorf("report: CVSS vector missing base metric %s", k)
		}
	}
	if b.scope != "U" && b.scope != "C" {
		return 0, "", fmt.Errorf("report: CVSS scope must be U or C")
	}
	avW, ok1 := cvssWeights["AV"][b.av]
	acW, ok2 := cvssWeights["AC"][b.ac]
	uiW, ok3 := cvssWeights["UI"][b.ui]
	prW, ok4 := prWeight(b.pr, b.scope)
	cW, ok5 := cvssWeights["C"][b.c]
	iW, ok6 := cvssWeights["I"][b.i]
	aW, ok7 := cvssWeights["A"][b.a]
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) {
		return 0, "", fmt.Errorf("report: CVSS vector has an unknown metric value")
	}

	isc := 1 - (1-cW)*(1-iW)*(1-aW)
	var impact float64
	if b.scope == "C" {
		impact = 7.52*(isc-0.029) - 3.25*math.Pow(isc-0.02, 15)
	} else {
		impact = 6.42 * isc
	}
	expl := 8.22 * avW * acW * prW * uiW
	switch {
	case impact <= 0:
		score = 0
	case b.scope == "C":
		score = roundup(math.Min(1.08*(impact+expl), 10))
	default:
		score = roundup(math.Min(impact+expl, 10))
	}
	return score, Rating(score), nil
}

// roundup is the CVSS v3.1 "Roundup" function: round up to one decimal place.
func roundup(x float64) float64 {
	i := int(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000
	}
	return (math.Floor(float64(i)/10000) + 1) / 10
}

// Rating maps a base score to its qualitative severity (CVSS v3.1 table).
func Rating(score float64) string {
	switch {
	case score <= 0:
		return "none"
	case score < 4.0:
		return "low"
	case score < 7.0:
		return "medium"
	case score < 9.0:
		return "high"
	default:
		return "critical"
	}
}
