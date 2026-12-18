// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package advisories

import (
	"regexp"
	"strings"
)

// Device is an inventoried equipment or software, as matched against the
// advisories.
type Device struct {
	Host    string `json:"host"`
	Vendor  string `json:"vendor"`
	Product string `json:"product"` // model or product family
	Version string `json:"version"` // firmware or software version
	Source  string `json:"source"`  // snmp, show-version, inventory
}

var (
	entMfg   = regexp.MustCompile(`(?m)entPhysicalMfgName\.\d+ = STRING: "?([^"\n]+)"?`)
	entModel = regexp.MustCompile(`(?m)entPhysicalModelName\.\d+ = STRING: "?([^"\n]+)"?`)
	entSoft  = regexp.MustCompile(`(?m)entPhysicalSoftwareRev\.\d+ = STRING: "?([^"\n]+)"?`)
	entFirm  = regexp.MustCompile(`(?m)entPhysicalFirmwareRev\.\d+ = STRING: "?([^"\n]+)"?`)
	sysDescr = regexp.MustCompile(`(?m)sysDescr\.0 = STRING: "?([^"\n]+)"?`)

	ciscoVer   = regexp.MustCompile(`Cisco IOS(?: XE)? Software.*?Version ([0-9][0-9A-Za-z.()]*)`)
	ciscoXE    = regexp.MustCompile(`Cisco IOS XE Software`)
	ciscoNX    = regexp.MustCompile(`(?s)Cisco Nexus Operating System.*?(?:NXOS|system):\s+version ([0-9][0-9A-Za-z.()]*)`)
	ciscoMod   = regexp.MustCompile(`(?m)^[Cc]isco (\S+) \(.*\) processor`)
	junosVer   = regexp.MustCompile(`(?m)^Junos: ([0-9][0-9A-Za-z.-]*)`)
	junosMod   = regexp.MustCompile(`(?m)^Model: (\S+)`)
	fortiVer   = regexp.MustCompile(`(?m)^Version: (\S+) v([0-9.]+)`)
	mikroVer   = regexp.MustCompile(`(?m)^\s*version: ([0-9][0-9.]*)`)
	mikroBoard = regexp.MustCompile(`(?m)^\s*board-name: (.+)$`)
)

// FromSNMP reads an snmpwalk of ENTITY-MIB (and sysDescr) into a device.
func FromSNMP(host, walk string) (Device, bool) {
	d := Device{Host: host, Source: "snmp"}
	if m := entMfg.FindStringSubmatch(walk); m != nil {
		d.Vendor = strings.TrimSpace(m[1])
	}
	if m := entModel.FindStringSubmatch(walk); m != nil {
		d.Product = strings.TrimSpace(m[1])
	}
	for _, re := range []*regexp.Regexp{entSoft, entFirm} {
		for _, m := range re.FindAllStringSubmatch(walk, -1) {
			if v := strings.TrimSpace(m[1]); v != "" && d.Version == "" {
				d.Version = v
			}
		}
	}
	if m := sysDescr.FindStringSubmatch(walk); m != nil {
		if sd, ok := FromShowVersion(host, m[1]); ok {
			if d.Version == "" {
				d.Version = sd.Version
			}
			if d.Vendor == "" {
				d.Vendor = sd.Vendor
			}
			if d.Product == "" || ciscoXE.MatchString(m[1]) {
				d.Product = sd.Product
			}
		}
	}
	return d, d.Version != "" && (d.Vendor != "" || d.Product != "")
}

// FromShowVersion reads the version output of the usual network systems.
func FromShowVersion(host, out string) (Device, bool) {
	d := Device{Host: host, Source: "show-version"}
	switch {
	case ciscoNX.MatchString(out):
		d.Vendor, d.Product, d.Version = "Cisco", "NX-OS", ciscoNX.FindStringSubmatch(out)[1]
	case ciscoVer.MatchString(out):
		d.Vendor, d.Product, d.Version = "Cisco", "IOS", ciscoVer.FindStringSubmatch(out)[1]
		if ciscoXE.MatchString(out) {
			d.Product = "IOS XE"
		}
	case junosVer.MatchString(out):
		d.Vendor, d.Product, d.Version = "Juniper", "Junos OS", junosVer.FindStringSubmatch(out)[1]
	case fortiVer.MatchString(out):
		m := fortiVer.FindStringSubmatch(out)
		d.Vendor, d.Product, d.Version = "Fortinet", "FortiOS", m[2]
	case mikroVer.MatchString(out) && mikroBoard.MatchString(out):
		d.Vendor, d.Product, d.Version = "MikroTik", "RouterOS", mikroVer.FindStringSubmatch(out)[1]
	default:
		return d, false
	}
	return d, true
}

// Model returns the hardware model read from a "show version", if any.
func Model(out string) string {
	if m := ciscoMod.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	if m := junosMod.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	if m := mikroBoard.FindStringSubmatch(out); m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}
