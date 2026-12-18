// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package collect

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/SamGhosted/SENTINEL/ghost/internal/inventory"
	"github.com/SamGhosted/SENTINEL/ghost/internal/oui"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vault"
)

// SNMPCollector reads a network equipment's identity over SNMPv3 (E2):
// system group (sysDescr, sysName, sysObjectID) and the interfaces' MAC
// addresses (ifPhysAddress). authPriv only: a credential without
// authentication and privacy is refused, and SNMPv1/v2c communities are
// never used. GET and GETNEXT only: nothing is ever set.
type SNMPCollector struct {
	Cred    vault.Secret
	Port    uint16 // default 161
	Timeout time.Duration
	// Dial goes through GHOST's egress (UDP); default net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

const (
	oidSysDescr    = ".1.3.6.1.2.1.1.1.0"
	oidSysObjectID = ".1.3.6.1.2.1.1.2.0"
	oidSysName     = ".1.3.6.1.2.1.1.5.0"
	oidIfPhysAddr  = ".1.3.6.1.2.1.2.2.1.6"
	maxInterfaces  = 1024
)

func authProto(s string) (gosnmp.SnmpV3AuthProtocol, bool) {
	switch strings.ToUpper(strings.ReplaceAll(s, "-", "")) {
	case "SHA", "SHA1":
		return gosnmp.SHA, true
	case "SHA224":
		return gosnmp.SHA224, true
	case "SHA256", "":
		return gosnmp.SHA256, true
	case "SHA384":
		return gosnmp.SHA384, true
	case "SHA512":
		return gosnmp.SHA512, true
	}
	return 0, false // MD5 refused
}

func privProto(s string) (gosnmp.SnmpV3PrivProtocol, bool) {
	switch strings.ToUpper(strings.ReplaceAll(s, "-", "")) {
	case "AES", "AES128", "":
		return gosnmp.AES, true
	case "AES192":
		return gosnmp.AES192C, true
	case "AES256":
		return gosnmp.AES256C, true
	}
	return 0, false // DES refused
}

// Collect reads host and returns the observation (also applied to inv when
// not nil).
func (c SNMPCollector) Collect(ctx context.Context, host string, inv *inventory.Inventory) (inventory.Observation, error) {
	s := c.Cred
	ap, okA := authProto(s.AuthProto)
	pp, okP := privProto(s.PrivProto)
	if s.Username == "" || s.AuthKey == "" || s.PrivKey == "" || !okA || !okP {
		return inventory.Observation{}, errors.New("snmp: SNMPv3 authPriv with SHA-2 (or SHA-1) and AES is required")
	}
	port := c.Port
	if port == 0 {
		port = 161
	}
	t := c.Timeout
	if t <= 0 {
		t = 5 * time.Second
	}
	g := &gosnmp.GoSNMP{
		Target: host, Port: port, Transport: "udp", Version: gosnmp.Version3, Timeout: t, Retries: 1,
		MaxRepetitions: 20, Context: ctx, SecurityModel: gosnmp.UserSecurityModel, MsgFlags: gosnmp.AuthPriv,
		SecurityParameters: &gosnmp.UsmSecurityParameters{UserName: s.Username,
			AuthenticationProtocol: ap, AuthenticationPassphrase: s.AuthKey,
			PrivacyProtocol: pp, PrivacyPassphrase: s.PrivKey},
	}
	if c.Dial != nil {
		addr := net.JoinHostPort(host, fmt.Sprint(port))
		conn, err := c.Dial(ctx, "udp", addr)
		if err != nil {
			return inventory.Observation{}, err
		}
		g.Conn = conn
	} else if err := g.Connect(); err != nil {
		return inventory.Observation{}, err
	}
	defer g.Conn.Close()
	r, err := g.Get([]string{oidSysDescr, oidSysObjectID, oidSysName})
	if err != nil {
		return inventory.Observation{}, fmt.Errorf("snmp %s: %w", host, err)
	}
	o := inventory.Observation{Source: "snmpv3", Seen: time.Now().UTC(), Addresses: []string{host}, Type: "network", Confidence: inventory.Confirmed}
	for _, v := range r.Variables {
		val := ""
		switch x := v.Value.(type) {
		case []byte:
			val = clip(string(x))
		case string:
			val = clip(x)
		}
		switch v.Name {
		case oidSysDescr:
			o.Model = firstLine(val)
			o.OS = osFromSysDescr(val)
		case oidSysName:
			o.Hostname = val
		}
	}
	n := 0
	_ = g.BulkWalk(oidIfPhysAddr, func(p gosnmp.SnmpPDU) error {
		if n++; n > maxInterfaces {
			return errors.New("too many interfaces")
		}
		if b, ok := p.Value.([]byte); ok && len(b) == 6 && !allZero(b) {
			o.MACs = append(o.MACs, net.HardwareAddr(b).String())
		}
		return nil
	})
	if len(o.MACs) > 0 {
		o.Vendor = oui.Default().Lookup(o.MACs[0])
	}
	if inv != nil {
		inv.Apply(o)
	}
	return o, nil
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func clip(s string) string {
	s = strings.ToValidUTF8(s, "")
	if len(s) > 256 {
		s = s[:256]
	}
	return strings.TrimSpace(s)
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return strings.TrimSpace(l)
}

func osFromSysDescr(d string) string {
	l := strings.ToLower(d)
	for _, k := range []struct{ in, os string }{{"routeros", "RouterOS"}, {"cisco ios", "Cisco IOS"}, {"nx-os", "Cisco NX-OS"},
		{"junos", "Junos"}, {"fortios", "FortiOS"}, {"pan-os", "PAN-OS"}, {"linux", "Linux"}, {"windows", "Windows"}} {
		if strings.Contains(l, k.in) {
			return k.os
		}
	}
	return ""
}
