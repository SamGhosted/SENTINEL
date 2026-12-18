// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package pkgvuln is GHOST's authenticated vulnerability assessment
// (docs/ghost/ANALYSE-AUTHENTIFIEE.md): it compares the EXACT versions of the
// packages installed on a system (read from the package database by a
// read-only collector run with the client's account) with the fixed versions
// the distribution itself publishes, through the OSV database (Debian,
// Ubuntu, AlmaLinux, Rocky Linux, Red Hat, SUSE, Alpine…).
//
// This is what the large vulnerability scanners do with credentialed scans,
// and it is far more precise than comparing upstream versions: a
// distribution backports fixes without changing the upstream number, so
// "openssl 3.0.13" may be fixed or not depending on its Debian revision.
// Here the comparison uses each distribution's own version rules (dpkg,
// rpmvercmp, apk), checked against the reference implementations.
//
// The database is read OFFLINE (an OSV archive downloaded out of band); the
// package has no network access and no clock.
package pkgvuln

import (
	"errors"
	"fmt"
	"strings"
)

// Package is one installed package.
type Package struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Source        string `json:"source,omitempty"`         // source package (dpkg) or origin (apk)
	SourceVersion string `json:"source_version,omitempty"` // dpkg: source version when it differs (binNMU)
	Arch          string `json:"arch,omitempty"`
}

// Inventory is what a collector exports under data.packages.
type Inventory struct {
	Ecosystem string    `json:"ecosystem"` // OSV ecosystem, e.g. "Debian:12", "Ubuntu:24.04:LTS"
	Manager   string    `json:"manager"`   // dpkg, rpm, apk
	Items     []Package `json:"items"`
}

// MaxPackages bounds an inventory.
const MaxPackages = 50000

// Check validates an inventory.
func (inv Inventory) Check() error {
	if KindOf(inv.Ecosystem) == 0 {
		return fmt.Errorf("pkgvuln: unsupported ecosystem %q", inv.Ecosystem)
	}
	if len(inv.Items) == 0 || len(inv.Items) > MaxPackages {
		return errors.New("pkgvuln: empty or oversized package list")
	}
	return nil
}

// key is the name and version under which OSV knows a package: the source
// package for Debian and Ubuntu, the origin for Alpine, the binary name for
// RPM distributions.
func (inv Inventory) key(p Package) (string, string) {
	name, ver := p.Name, p.Version
	switch KindOf(inv.Ecosystem) {
	case KindDpkg, KindAPK:
		if s := strings.TrimSpace(p.Source); s != "" {
			name = s
		}
		if s := strings.TrimSpace(p.SourceVersion); s != "" {
			ver = s
		}
	}
	return name, ver
}

// Names returns the OSV package names of the inventory.
func (inv Inventory) Names() map[string]bool {
	out := map[string]bool{}
	for _, p := range inv.Items {
		n, _ := inv.key(p)
		out[n] = true
	}
	return out
}
