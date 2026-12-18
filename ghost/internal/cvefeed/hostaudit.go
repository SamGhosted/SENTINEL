// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cvefeed

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/hostaudit"
)

const maxHostauditBytes = 32 << 20

// PackagesFromHostaudit derives the packages to look up from a host-audit
// report (ghost.hostaudit.v1): its installed packages, mapped to an OSV
// ecosystem. The ecosystem is scoped to the exact OS release when the report's
// host section identifies the distribution and version (for example a dpkg
// package on Debian 12 becomes "Debian:12", an apk package on Alpine 3.19
// becomes "Alpine:v3.19"): OSV versions its Linux-distribution ecosystems, so a
// release-scoped query returns the advisories for that release only, instead of
// every release of the distribution. When the distribution or version is
// missing or not one we map confidently, it falls back to the package
// manager's unscoped ecosystem — never guessing a release it cannot read.
// Packages whose manager has no OSV ecosystem are skipped.
func PackagesFromHostaudit(evidence []byte) ([]Package, error) {
	if len(evidence) == 0 || len(evidence) > maxHostauditBytes {
		return nil, errors.New("cvefeed: host-audit evidence empty or too large")
	}
	var rep struct {
		Format   string              `json:"format"`
		Host     hostaudit.Host      `json:"host"`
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
		eco := ecosystemFor(p.Manager, rep.Host.Distribution, rep.Host.Version)
		if eco == "" || p.Name == "" {
			continue
		}
		out = append(out, Package{Ecosystem: eco, Name: p.Name})
	}
	return out, nil
}

// ecosystemFor resolves the OSV ecosystem for a package, preferring the exact
// distribution and release read from the host-audit report's host section over
// the bare package-manager guess. distribution is the /etc/os-release ID (for
// example "debian", "ubuntu", "alpine", "rocky", "almalinux") and version its
// VERSION_ID. The release-scoped forms follow the OSV schema's ecosystems
// table (ossf/osv-schema): "Debian:<n>", "Alpine:v<major.minor>" (the "v" is
// required), "Rocky Linux:<n>", "AlmaLinux:<n>". Ubuntu's OSV naming carries a
// mandatory ":LTS" suffix on LTS releases that VERSION_ID alone cannot confirm,
// and Red Hat's uses a CPE rather than a release number, so both stay unscoped;
// Ubuntu is still corrected away from the dpkg default of "Debian".
//
// A distribution is only used to scope a package installed by that
// distribution's own package manager (dpkg for Debian/Ubuntu, apk for Alpine,
// rpm for Rocky/AlmaLinux): a cross-distribution package (a snap, a pip wheel)
// carried in the report is not in the distribution's ecosystem, so it keeps the
// manager's own answer. Anything unrecognised falls back to
// ecosystemForManager, preserving the earlier behaviour.
func ecosystemFor(manager, distribution, version string) string {
	switch strings.ToLower(strings.TrimSpace(distribution)) {
	case "debian":
		if manager == "dpkg" {
			if n := majorVersion(version); n != "" {
				return "Debian:" + n
			}
		}
	case "ubuntu":
		if manager == "dpkg" {
			// Without a release-scoped form, do not let Ubuntu fall through to
			// the dpkg default "Debian" (a different ecosystem).
			return "Ubuntu"
		}
	case "alpine":
		if manager == "apk" {
			if mm := majorMinorVersion(version); mm != "" {
				return "Alpine:v" + mm
			}
		}
	case "rocky":
		if manager == "rpm" {
			if n := majorVersion(version); n != "" {
				return "Rocky Linux:" + n
			}
		}
	case "almalinux":
		if manager == "rpm" {
			if n := majorVersion(version); n != "" {
				return "AlmaLinux:" + n
			}
		}
	}
	return ecosystemForManager(manager)
}

// ecosystemForManager maps a host package manager to its unscoped OSV
// ecosystem: the fallback when the distribution and release are not known.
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

// majorVersion returns the leading numeric component of a VERSION_ID (for
// example "9.3" -> "9", "12" -> "12"), or "" when it does not start with a
// digit. Bounded so a hostile report cannot produce an unreasonable suffix.
func majorVersion(version string) string {
	major, _, _ := cutVersion(version)
	return major
}

// majorMinorVersion returns the "major.minor" of a VERSION_ID (for example
// "3.19.1" -> "3.19", "3.19" -> "3.19"), or "" when there is no numeric major.
// Alpine's OSV ecosystem is scoped to the release branch, not the point
// release, so the patch component is dropped.
func majorMinorVersion(version string) string {
	major, minor, ok := cutVersion(version)
	if major == "" {
		return ""
	}
	if !ok || minor == "" {
		return major
	}
	return major + "." + minor
}

// cutVersion splits a VERSION_ID into its first two numeric components. It
// accepts only digits in each component and caps their length, so a malformed
// or hostile os-release value never flows into an ecosystem string unchecked.
func cutVersion(version string) (major, minor string, hasMinor bool) {
	version = strings.TrimSpace(version)
	parts := strings.SplitN(version, ".", 3)
	major = numeric(parts[0])
	if major == "" {
		return "", "", false
	}
	if len(parts) >= 2 {
		if m := numeric(parts[1]); m != "" {
			return major, m, true
		}
	}
	return major, "", false
}

// numeric returns s when it is a non-empty run of at most 4 ASCII digits, else
// "".
func numeric(s string) string {
	if s == "" || len(s) > 4 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return ""
		}
	}
	return s
}
