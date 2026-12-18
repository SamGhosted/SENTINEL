// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"image/png"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp"
)

// TestInitPrintsManualKeyAndQR: enrolment must not depend on a QR code drawn
// in a terminal, which phones often cannot read (lab correction C2).
func TestInitPrintsManualKeyAndQR(t *testing.T) {
	dir := t.TempDir()
	ws, qr := filepath.Join(dir, "ws"), filepath.Join(dir, "totp.png")
	var out, errb bytes.Buffer
	if rc := run([]string{"init", "-workspace", ws, "-org", "Labo", "-admin", "alice", "-qr", qr}, &out, &errb); rc != 0 {
		t.Fatalf("init: %d %s", rc, errb.String())
	}
	m := regexp.MustCompile(`clé ([A-Z2-7 ]+), type`).FindStringSubmatch(out.String())
	u := regexp.MustCompile(`lien : (otpauth://\S+)`).FindStringSubmatch(out.String())
	if m == nil || u == nil {
		t.Fatalf("manual key or link missing:\n%s", out.String())
	}
	k, err := otp.NewKeyFromURL(u[1])
	if err != nil {
		t.Fatal(err)
	}
	if strings.ReplaceAll(m[1], " ", "") != k.Secret() {
		t.Fatalf("manual key %q does not match the link secret", m[1])
	}
	fi, err := os.Stat(qr)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("QR file: %v %v", fi, err)
	}
	f, err := os.Open(qr)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := png.Decode(f); err != nil {
		t.Fatalf("QR is not a PNG: %v", err)
	}
	// An existing file is never overwritten.
	if rc := run([]string{"user-add", "-workspace", ws, "-name", "bob", "-qr", qr}, &out, &errb); rc == 0 {
		t.Fatal("existing QR file overwritten")
	}
	if strings.Contains(out.String(), "Utilisateur : bob") {
		t.Fatal("account created although its QR file was refused")
	}
}

// TestSelfSignedNamesListenAddresses: the automatic certificate names the
// console and hub addresses, and is renewed when an address is added (C3).
func TestSelfSignedNamesListenAddresses(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := tlsConfig(ws, "", "", "192.168.48.129:8770", "0.0.0.0:8771"); err != nil {
		t.Fatal(err)
	}
	crt := filepath.Join(ws, "keys", "console.crt")
	if !selfSignedCovers(crt, []string{"192.168.48.129", "localhost"}, time.Now()) {
		t.Fatal("listen address missing from the certificate")
	}
	if selfSignedCovers(crt, []string{"10.66.0.10"}, time.Now()) {
		t.Fatal("unexpected name")
	}
	if _, err := tlsConfig(ws, "", "", "192.168.48.129:8770", "10.66.0.10:8771"); err != nil {
		t.Fatal(err)
	}
	if !selfSignedCovers(crt, []string{"192.168.48.129", "10.66.0.10"}, time.Now()) {
		t.Fatal("certificate not renewed for the new hub address")
	}
}
