// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package collect

import (
	"context"
	"os"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/vault"
)

// TestSNMPv3LiveAgent runs against a real snmpd when GHOST_SNMP_TEST is set
// to host (port 16161, user ghostro / SHA-256 / AES).
func TestSNMPv3LiveAgent(t *testing.T) {
	host := os.Getenv("GHOST_SNMP_TEST")
	if host == "" {
		t.Skip("GHOST_SNMP_TEST not set")
	}
	o, err := SNMPCollector{Port: 16161, Cred: vault.Secret{Username: "ghostro", AuthProto: "SHA-256", AuthKey: "authpass123", PrivProto: "AES", PrivKey: "privpass123"}}.Collect(context.Background(), host, nil)
	if err != nil {
		t.Fatal(err)
	}
	if o.Hostname != "labsw1" || o.Model == "" {
		t.Fatalf("%+v", o)
	}
	t.Logf("%+v", o)
	if _, err := (SNMPCollector{Port: 16161, Cred: vault.Secret{Username: "ghostro", AuthProto: "SHA-256", AuthKey: "wrongpass1", PrivProto: "AES", PrivKey: "privpass123"}}).Collect(context.Background(), host, nil); err == nil {
		t.Fatal("wrong key accepted")
	}
}

func TestSNMPRefusesWeakSettings(t *testing.T) {
	for _, s := range []vault.Secret{
		{Username: "u", AuthProto: "MD5", AuthKey: "a", PrivKey: "p"},
		{Username: "u", AuthKey: "a", PrivProto: "DES", PrivKey: "p"},
		{Username: "u", AuthKey: "a"},
	} {
		if _, err := (SNMPCollector{Cred: s}).Collect(context.Background(), "192.0.2.1", nil); err == nil {
			t.Fatalf("accepted %+v", s)
		}
	}
}

func TestWinRMRefusesWithoutCAOrAccount(t *testing.T) {
	if _, err := (WinRMRunner{Cred: vault.Secret{Username: "u", Password: "p"}}).Run(context.Background(), "h", nil); err == nil {
		t.Fatal("no CA accepted")
	}
	if _, err := (WinRMRunner{CACert: []byte("x")}).Run(context.Background(), "h", nil); err == nil {
		t.Fatal("no account accepted")
	}
}
