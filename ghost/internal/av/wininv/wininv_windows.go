// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build windows

package wininv

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	netapi32                    = windows.NewLazySystemDLL("netapi32.dll")
	procNetUserEnum             = netapi32.NewProc("NetUserEnum")
	procNetLocalGroupGetMembers = netapi32.NewProc("NetLocalGroupGetMembers")
)

// Collect takes the inventory. What cannot be read is listed in Errors.
func Collect() (Inventory, error) {
	inv := Inventory{Firewall: map[string]bool{}, BitLocker: "unknown", Defender: Defender{RealTime: "unknown"}}
	fail := func(what string, err error) { inv.Errors = append(inv.Errors, what+": "+err.Error()) }

	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		inv.OS.Product, _, _ = k.GetStringValue("ProductName")
		inv.OS.Edition, _, _ = k.GetStringValue("EditionID")
		inv.OS.Display, _, _ = k.GetStringValue("DisplayVersion")
		build, _, _ := k.GetStringValue("CurrentBuild")
		if ubr, _, err := k.GetIntegerValue("UBR"); err == nil {
			build = fmt.Sprintf("%s.%d", build, ubr)
		}
		inv.OS.Build = build
		k.Close()
	} else {
		fail("version", err)
	}

	seen := map[string]bool{}
	for _, root := range []string{`SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, root, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue
		}
		names, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, n := range names {
			sk, err := registry.OpenKey(registry.LOCAL_MACHINE, root+`\`+n, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			name, _, _ := sk.GetStringValue("DisplayName")
			ver, _, _ := sk.GetStringValue("DisplayVersion")
			pub, _, _ := sk.GetStringValue("Publisher")
			sys, _, _ := sk.GetIntegerValue("SystemComponent")
			sk.Close()
			if name == "" || sys == 1 || seen[name+ver] {
				continue
			}
			seen[name+ver] = true
			inv.Software = append(inv.Software, Software{Name: name, Version: ver, Publisher: pub})
		}
	}

	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages`, registry.ENUMERATE_SUB_KEYS); err == nil {
		names, _ := k.ReadSubKeyNames(-1)
		k.Close()
		kbs := map[string]bool{}
		for _, n := range names {
			if kb := HotfixFromPackage(n); kb != "" && !kbs[kb] {
				kbs[kb] = true
				inv.Hotfixes = append(inv.Hotfixes, kb)
			}
		}
	} else {
		fail("correctifs", err)
	}

	rt := "unknown"
	for _, p := range []string{`SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`, `SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`} {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, p, registry.QUERY_VALUE); err == nil {
			if v, _, err := k.GetIntegerValue("DisableRealtimeMonitoring"); err == nil {
				rt = map[bool]string{true: "off", false: "on"}[v == 1]
			} else if rt == "unknown" {
				rt = "on" // the key exists without the value: the default, enabled
			}
			k.Close()
			if rt != "unknown" {
				break
			}
		}
	}
	inv.Defender.RealTime = rt
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows Defender\Signature Updates`, registry.QUERY_VALUE); err == nil {
		inv.Defender.Signatures, _, _ = k.GetStringValue("AVSignatureVersion")
		k.Close()
	}

	for name, key := range map[string]string{"domain": "DomainProfile", "private": "StandardProfile", "public": "PublicProfile"} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\`+key, registry.QUERY_VALUE)
		if err != nil {
			fail("pare-feu "+name, err)
			continue
		}
		v, _, err := k.GetIntegerValue("EnableFirewall")
		k.Close()
		if err == nil {
			inv.Firewall[name] = v == 1
		}
	}

	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = "C:"
	}
	if out, err := exec.Command(os.ExpandEnv(`${SystemRoot}\System32\manage-bde.exe`), "-status", drive).CombinedOutput(); err == nil { // #nosec G204 -- fixed system tool
		inv.BitLocker = BitLockerState(string(out))
	} else {
		fail("BitLocker", err)
	}

	admins, err := localAdmins()
	if err != nil {
		fail("administrateurs locaux", err)
	}
	users, err := localUsers()
	if err != nil {
		fail("comptes locaux", err)
	}
	host, _ := os.Hostname()
	for _, u := range users {
		u.Admin = admins[strings.ToLower(u.Name)] || admins[strings.ToLower(host+`\`+u.Name)]
		inv.Accounts = append(inv.Accounts, u)
	}
	return inv, nil
}

type userInfo1 struct {
	Name        *uint16
	Password    *uint16
	PasswordAge uint32
	Priv        uint32
	HomeDir     *uint16
	Comment     *uint16
	Flags       uint32
	ScriptPath  *uint16
}

const (
	maxPreferredLength = 0xFFFFFFFF
	ufAccountDisable   = 0x2
	filterNormal       = 0x2
)

func localUsers() ([]Account, error) {
	var buf *byte
	var read, total, resume uint32
	r, _, _ := procNetUserEnum.Call(0, 1, filterNormal, uintptr(unsafe.Pointer(&buf)), maxPreferredLength,
		uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
	if r != 0 {
		return nil, fmt.Errorf("NetUserEnum: %d", r)
	}
	defer windows.NetApiBufferFree(buf)
	infos := unsafe.Slice((*userInfo1)(unsafe.Pointer(buf)), read)
	out := make([]Account, 0, read)
	for _, u := range infos {
		out = append(out, Account{Name: windows.UTF16PtrToString(u.Name), Disabled: u.Flags&ufAccountDisable != 0})
	}
	return out, nil
}

// localAdmins returns the members of the local Administrators group, found
// by its well-known SID (its name depends on the language of Windows).
func localAdmins() (map[string]bool, error) {
	sid, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, err
	}
	group, _, _, err := sid.LookupAccount("")
	if err != nil {
		return nil, err
	}
	g, err := windows.UTF16PtrFromString(group)
	if err != nil {
		return nil, err
	}
	var buf *byte
	var read, total uintptr
	r, _, _ := procNetLocalGroupGetMembers.Call(0, uintptr(unsafe.Pointer(g)), 3, uintptr(unsafe.Pointer(&buf)), maxPreferredLength,
		uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), 0)
	if r != 0 {
		return nil, fmt.Errorf("NetLocalGroupGetMembers: %d", r)
	}
	defer windows.NetApiBufferFree(buf)
	members := unsafe.Slice((**uint16)(unsafe.Pointer(buf)), uint32(read))
	out := map[string]bool{}
	for _, m := range members {
		full := strings.ToLower(windows.UTF16PtrToString(m)) // DOMAIN\name
		out[full] = true
		if i := strings.LastIndex(full, `\`); i >= 0 {
			out[full[i+1:]] = true
		}
	}
	return out, nil
}
