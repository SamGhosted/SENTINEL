// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package wininv takes the inventory of a Windows machine for the GHOST
// agent (A9), natively (registry, account APIs), without PowerShell: the
// same facts collect-windows.ps1 gathers. The collection is Windows-only;
// turning an inventory into GHOST v1 records is common (and tested
// everywhere).
package wininv

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/winevt"
)

// ErrUnsupported: not a Windows system.
var ErrUnsupported = errors.New("wininv: the inventory is only taken on Windows")

// Inventory is what the agent reports about its machine.
type Inventory struct {
	OS        OS
	Software  []Software
	Hotfixes  []string // "KB5034441"
	Accounts  []Account
	Defender  Defender
	Firewall  map[string]bool // profile (domain, private, public) -> enabled
	BitLocker string          // "on", "off" or "unknown" (system drive)
	Errors    []string        // what could not be read, and why (reported, never hidden)
}

// OS is the version of Windows.
type OS struct{ Product, Edition, Display, Build string }

// Software is one installed program (Uninstall keys, 32 and 64 bits).
type Software struct{ Name, Version, Publisher string }

// Account is one local account.
type Account struct {
	Name     string
	Disabled bool
	Admin    bool
}

// Defender is the state of Microsoft Defender Antivirus.
type Defender struct {
	RealTime   string // "on", "off" or "unknown"
	Signatures string // signature version, if known
}

// Records turns inv into v1 records about host, one per fact. Each record
// has an identifier stable for the day: a second inventory the same day is
// refused by the collector as a duplicate, a new day reports again.
func Records(inv Inventory, host string, now time.Time) []winevt.Record {
	host = strings.ToLower(host)
	day := now.UTC().Format("2006-01-02")
	ts := now.UTC().Format(time.RFC3339Nano)
	var out []winevt.Record
	add := func(action, key string, attrs map[string]string) {
		for k, v := range attrs {
			if v == "" {
				delete(attrs, k)
			} else if len(v) > 256 {
				attrs[k] = v[:256]
			}
		}
		h := sha256.Sum256([]byte(host + "\x00" + action + "\x00" + key + "\x00" + day))
		out = append(out, winevt.Record{ID: "wi-" + hex.EncodeToString(h[:12]), Time: ts, Kind: "system", Action: action,
			Outcome: "success", Host: host, Process: "ghost-agent", Attrs: attrs})
	}
	add("inventory.os", "os", map[string]string{"product": inv.OS.Product, "edition": inv.OS.Edition, "version": inv.OS.Display, "build": inv.OS.Build})
	sw := append([]Software(nil), inv.Software...)
	sort.Slice(sw, func(i, j int) bool { return sw[i].Name+sw[i].Version < sw[j].Name+sw[j].Version })
	for _, s := range sw {
		add("inventory.software", s.Name+"\x00"+s.Version, map[string]string{"name": s.Name, "version": s.Version, "publisher": s.Publisher})
	}
	kbs := append([]string(nil), inv.Hotfixes...)
	sort.Strings(kbs)
	for _, kb := range kbs {
		add("inventory.hotfix", kb, map[string]string{"kb": kb})
	}
	for _, a := range inv.Accounts {
		add("inventory.account", a.Name, map[string]string{"account": a.Name, "disabled": strconv.FormatBool(a.Disabled), "admin": strconv.FormatBool(a.Admin)})
	}
	add("inventory.defender", "defender", map[string]string{"realtime": inv.Defender.RealTime, "signatures": inv.Defender.Signatures})
	fw := map[string]string{}
	for p, on := range inv.Firewall {
		fw[p] = strconv.FormatBool(on)
	}
	add("inventory.firewall", "firewall", fw)
	add("inventory.bitlocker", "bitlocker", map[string]string{"system_drive": inv.BitLocker})
	for i, e := range inv.Errors {
		add("inventory.error", strconv.Itoa(i)+e, map[string]string{"error": e})
	}
	return out
}

// HotfixFromPackage extracts the KB number of a servicing package name
// ("Package_for_KB5034441~31bf3856ad364e35~amd64~~19041.3920.1.2").
func HotfixFromPackage(name string) string {
	u := strings.ToUpper(name)
	i := strings.Index(u, "KB")
	if i < 0 {
		return ""
	}
	j := i + 2
	for j < len(u) && u[j] >= '0' && u[j] <= '9' {
		j++
	}
	if j-i < 6 { // KB plus at least four digits
		return ""
	}
	return u[i:j]
}

// BitLockerState reads the output of "manage-bde -status C:", in English or
// French; anything else is "unknown" (never guessed).
func BitLockerState(out string) string {
	l := strings.ToLower(out)
	switch {
	case strings.Contains(l, "protection on"), strings.Contains(l, "protection activée"):
		return "on"
	case strings.Contains(l, "protection off"), strings.Contains(l, "protection désactivée"):
		return "off"
	}
	return "unknown"
}
