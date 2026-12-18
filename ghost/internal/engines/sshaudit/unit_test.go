// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package sshaudit

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"testing"
)

func TestWireKexInitRoundTrip(t *testing.T) {
	c1, c2 := net.Pipe()
	done := make(chan error, 1)
	want := kexInit{
		KexAlgorithms:                       []string{"curve25519-sha256", "diffie-hellman-group14-sha256"},
		ServerHostKeyAlgorithms:             []string{"ssh-ed25519"},
		EncryptionAlgorithmsClientToServer:  []string{"aes256-gcm@openssh.com"},
		EncryptionAlgorithmsServerToClient:  []string{"aes256-gcm@openssh.com"},
		MacAlgorithmsClientToServer:         []string{"hmac-sha2-256-etm@openssh.com"},
		MacAlgorithmsServerToClient:         []string{"hmac-sha2-256-etm@openssh.com"},
		CompressionAlgorithmsClientToServer: []string{"none"},
		CompressionAlgorithmsServerToClient: []string{"none"},
		FirstKexPacketFollows:               true,
	}
	go func() { done <- writeKexInit(c1, want) }()
	got, err := readKexInit(c2)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2][]string{
		{got.KexAlgorithms, want.KexAlgorithms},
		{got.ServerHostKeyAlgorithms, want.ServerHostKeyAlgorithms},
		{got.EncryptionAlgorithmsClientToServer, want.EncryptionAlgorithmsClientToServer},
		{got.MacAlgorithmsClientToServer, want.MacAlgorithmsClientToServer},
		{got.CompressionAlgorithmsClientToServer, want.CompressionAlgorithmsClientToServer},
	} {
		if strings.Join(pair[0], ",") != strings.Join(pair[1], ",") {
			t.Errorf("got %v, want %v", pair[0], pair[1])
		}
	}
	if !got.FirstKexPacketFollows {
		t.Error("FirstKexPacketFollows not round-tripped")
	}
}

func TestReadKexInitRejectsWrongMessage(t *testing.T) {
	var buf bytes.Buffer
	if err := writePacket(&buf, []byte{21, 0}); err != nil { // SSH_MSG_NEWKEYS, not KEXINIT
		t.Fatal(err)
	}
	if _, err := readKexInit(&buf); !errors.Is(err, errProtocol) {
		t.Fatalf("got %v, want errProtocol", err)
	}
}

func TestPacketLengthBounds(t *testing.T) {
	// A packet_length claiming more than maxPacketLen is refused before any
	// allocation sized by it.
	var buf bytes.Buffer
	buf.Write([]byte{0x7f, 0xff, 0xff, 0xff}) // huge length
	if _, err := readPacket(&buf); !errors.Is(err, errProtocol) {
		t.Fatalf("got %v, want errProtocol", err)
	}
	// Too small a length (less than 1+minPaddingLen) is refused too.
	buf.Reset()
	buf.Write([]byte{0, 0, 0, 2, 0, 0})
	if _, err := readPacket(&buf); !errors.Is(err, errProtocol) {
		t.Fatalf("short packet: got %v, want errProtocol", err)
	}
}

func TestNameListBounds(t *testing.T) {
	// A length prefix larger than the actual remaining bytes is refused.
	if _, _, err := getNameList([]byte{0, 0, 0, 10, 'a'}); !errors.Is(err, errProtocol) {
		t.Fatalf("got %v, want errProtocol", err)
	}
	// A length prefix larger than maxNameListBytes is refused even if the
	// buffer happens to be that large (bounds the claim, not just the read).
	huge := make([]byte, 4+maxNameListBytes+1)
	huge[0], huge[1], huge[2], huge[3] = 0, 1, 0, 1 // 0x00010001 > maxNameListBytes
	if _, _, err := getNameList(huge); !errors.Is(err, errProtocol) {
		t.Fatalf("got %v, want errProtocol", err)
	}
	// Round trip, including an empty entry dropped (not reported as a name).
	names, rest, err := getNameList(putNameList(nil, []string{"a", "b"}))
	if err != nil {
		t.Fatal(err)
	}
	if len(rest) != 0 || strings.Join(names, ",") != "a,b" {
		t.Fatalf("got %v, rest %v", names, rest)
	}
	names, _, err = getNameList(append(binaryLen(1), ','))
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 0 {
		t.Fatalf("a lone comma must yield no names, got %v", names)
	}
}

func binaryLen(n uint32) []byte {
	return []byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
}

func TestReadIdentificationSkipsPrecedingLines(t *testing.T) {
	r := strings.NewReader("Welcome to our server\r\nSSH-2.0-OpenSSH_9.6\r\nnot read\r\n")
	line, err := readIdentification(r)
	if err != nil {
		t.Fatal(err)
	}
	if line != "SSH-2.0-OpenSSH_9.6" {
		t.Fatalf("got %q", line)
	}
}

func TestReadIdentificationBounds(t *testing.T) {
	// More junk lines than maxIdentLines: refused, not an unbounded read.
	r := strings.NewReader(strings.Repeat("junk\r\n", maxIdentLines+5))
	if _, err := readIdentification(r); !errors.Is(err, errProtocol) {
		t.Fatalf("got %v, want errProtocol", err)
	}
	// A line longer than maxIdentLineLen: refused.
	r = strings.NewReader(strings.Repeat("x", maxIdentLineLen+10) + "\r\n")
	if _, err := readIdentification(r); !errors.Is(err, errProtocol) {
		t.Fatalf("long line: got %v, want errProtocol", err)
	}
}

func TestParseIdent(t *testing.T) {
	cases := map[string][2]string{
		"SSH-2.0-OpenSSH_9.6":            {"2.0", "OpenSSH_9.6"},
		"SSH-2.0-dropbear_2022.83":       {"2.0", "dropbear_2022.83"},
		"SSH-1.99-OpenSSH_3.0":           {"1.99", "OpenSSH_3.0"},
		"SSH-2.0-mysoftware_1.0 comment": {"2.0", "mysoftware_1.0"},
		"SSH-garbage":                    {"", ""},
	}
	for in, want := range cases {
		proto, sw := parseIdent(in)
		if proto != want[0] || sw != want[1] {
			t.Errorf("%q: got (%q,%q), want (%q,%q)", in, proto, sw, want[0], want[1])
		}
	}
}

func TestWeaknessesModernServiceIsClean(t *testing.T) {
	s := Service{
		Identified: true, ProtocolVersion: "2.0", KexInitRead: true,
		KexAlgorithms:                      []string{"curve25519-sha256", "sntrup761x25519-sha512@openssh.com"},
		ServerHostKeyAlgorithms:            []string{"ssh-ed25519", "rsa-sha2-512"},
		EncryptionAlgorithmsClientToServer: []string{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"},
		EncryptionAlgorithmsServerToClient: []string{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"},
		MacAlgorithmsClientToServer:        []string{"hmac-sha2-256-etm@openssh.com"},
		MacAlgorithmsServerToClient:        []string{"hmac-sha2-256-etm@openssh.com"},
	}
	if w := weaknesses(s); len(w) != 0 {
		t.Fatalf("a modern service must raise no weakness, got %+v", w)
	}
}

func TestWeaknessesDetectsEachCategory(t *testing.T) {
	s := Service{
		Identified: true, ProtocolVersion: "1.99", KexInitRead: true,
		KexAlgorithms:                      []string{"diffie-hellman-group1-sha1"},
		ServerHostKeyAlgorithms:            []string{"ssh-dss"},
		EncryptionAlgorithmsClientToServer: []string{"3des-cbc"},
		EncryptionAlgorithmsServerToClient: []string{"3des-cbc"},
		MacAlgorithmsClientToServer:        []string{"hmac-md5"},
		MacAlgorithmsServerToClient:        []string{"hmac-md5"},
	}
	w := weaknesses(s)
	rules := map[string]bool{}
	for _, x := range w {
		rules[x.rule] = true
	}
	for _, want := range []string{RuleLegacyProtocol, RuleWeakKeyExchange, RuleWeakHostKey, RuleWeakCipher, RuleWeakMAC} {
		if !rules[want] {
			t.Errorf("missing %s in %+v", want, w)
		}
	}
}

func TestWeaknessesSilentWhenKexNotRead(t *testing.T) {
	s := Service{Identified: true, ProtocolVersion: "2.0", KexInitRead: false, Note: "no key-exchange reply read"}
	if w := weaknesses(s); len(w) != 0 {
		t.Fatalf("no claim should be made about algorithms never read, got %+v", w)
	}
}

func TestFindingsRejectsWrongFormat(t *testing.T) {
	if _, err := Findings([]byte(`{"format":"something.else"}`)); err == nil {
		t.Fatal("accepted the wrong format")
	}
	if _, err := Findings(nil); err == nil {
		t.Fatal("accepted empty evidence")
	}
}
