// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package adlive

import (
	"context"
	"encoding/binary"
	"strconv"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/SamGhosted/SENTINEL/ghost/internal/idacquire"
)

func sid(rid uint32) []byte {
	b := []byte{1, 5, 0, 0, 0, 0, 0, 5}
	for _, x := range []uint32{21, 1, 2, 3, rid} {
		b = binary.LittleEndian.AppendUint32(b, x)
	}
	return b
}

func obj(dn string, rid uint32, name, uac string, cls []string, members ...string) *ldap.Entry {
	return &ldap.Entry{DN: dn, Attributes: []*ldap.EntryAttribute{
		{Name: "objectSid", ByteValues: [][]byte{sid(rid)}, Values: []string{string(sid(rid))}},
		{Name: "sAMAccountName", Values: []string{name}},
		{Name: "userAccountControl", Values: []string{uac}},
		{Name: "objectClass", Values: cls},
		{Name: "member", Values: members},
	}}
}

type fakeDir struct{ entries []*ldap.Entry }

func (f fakeDir) SearchWithPaging(r *ldap.SearchRequest, _ uint32) (*ldap.SearchResult, error) {
	return &ldap.SearchResult{Entries: f.entries}, nil
}

func TestSidString(t *testing.T) {
	if s, ok := sidString(sid(512)); !ok || s != "S-1-5-21-1-2-3-512" {
		t.Fatal(s)
	}
	if _, ok := sidString([]byte{1, 2, 0}); ok {
		t.Fatal("short SID accepted")
	}
}

func TestDomainBecomesIdentityGraph(t *testing.T) {
	user := []string{"top", "person", "user"}
	d := fakeDir{[]*ldap.Entry{
		obj("CN=alice,DC=lab", 1101, "alice", "512", user),
		obj("CN=roast,DC=lab", 1102, "roast", strconv.Itoa(512|uacNoPreauth), user),
		obj("CN=Domain Admins,DC=lab", 512, "Domain Admins", "", []string{"top", "group"}, "cn=alice,dc=lab", "CN=Helpdesk,DC=lab", "CN=DC1,DC=lab"),
		obj("CN=Helpdesk,DC=lab", 1200, "Helpdesk", "", []string{"top", "group"}, "CN=roast,DC=lab", "CN=unknown,DC=lab"),
		obj("CN=DC1,DC=lab", 1000, "DC1$", strconv.Itoa(uacServerTrust), []string{"top", "user", "computer"}),
	}}
	inv, err := read(d, "DC=lab")
	if err != nil {
		t.Fatal(err)
	}
	s := string(inv)
	for _, want := range []string{`"id":"S-1-5-21-1-2-3-1102","name":"roast","entry":true`, `"name":"DC1$","critical":true`,
		`{"member":"S-1-5-21-1-2-3-1200","group":"S-1-5-21-1-2-3-512"}`} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %s in %s", want, s)
		}
	}
	if strings.Contains(s, `"member":"S-1-5-21-1-2-3-1000"`) {
		t.Fatal("a computer must not become a group member principal")
	}
	if _, err := (idacquire.ADSource{Data: inv}).Collect(context.Background()); err != nil {
		t.Fatalf("idacquire refuses the live inventory: %v", err)
	}
}

func TestRefusesIncompleteConfiguration(t *testing.T) {
	if _, err := (Source{Addr: "dc:636"}).Inventory(context.Background()); err == nil {
		t.Fatal("must refuse without account and dialer")
	}
}
