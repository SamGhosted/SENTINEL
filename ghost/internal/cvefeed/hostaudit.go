package cvefeed

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/SamGhosted/SENTINEL/ghost/internal/hostaudit"
)

const maxHostauditBytes = 32 << 20

// PackagesFromHostaudit derives the packages to look up from a host-audit
// report (ghost.hostaudit.v1): its installed packages, mapped from their
// manager (dpkg, apk, rpm) to an OSV ecosystem. Packages whose manager has no
// OSV ecosystem are skipped.
func PackagesFromHostaudit(evidence []byte) ([]Package, error) {
	if len(evidence) == 0 || len(evidence) > maxHostauditBytes {
		return nil, errors.New("cvefeed: host-audit evidence empty or too large")
	}
	var rep struct {
		Format   string             `json:"format"`
		Packages []hostaudit.Package `json:"packages"`
	}
	dec := json.NewDecoder(bytes.NewReader(evidence))
	if err := dec.Decode(&rep); err != nil {
		return nil, fmt.Errorf("cvefeed: host-audit evidence: %w", err)
	}
	if rep.Format != hostaudit.ReportFormat {
		return nil, fmt.Errorf("cvefeed: not a host-audit report (format %q)", rep.Format)
	}
	var out []Package
	for _, p := range rep.Packages {
		eco := ecosystemForManager(p.Manager)
		if eco == "" || p.Name == "" {
			continue
		}
		out = append(out, Package{Ecosystem: eco, Name: p.Name})
	}
	return out, nil
}

// ecosystemForManager maps a host package manager to its OSV ecosystem.
func ecosystemForManager(manager string) string {
	switch manager {
	case "dpkg":
		return "Debian"
	case "apk":
		return "Alpine"
	case "rpm":
		return "Red Hat"
	default:
		return ""
	}
}
