// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

type fakeAD struct {
	uac    map[string]int // sAMAccountName -> userAccountControl
	filter []string
}

func (f *fakeAD) Search(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
	f.filter = append(f.filter, r.Filter)
	out := &ldap.SearchResult{}
	for n, u := range f.uac {
		if r.Filter == "(&(objectCategory=person)(sAMAccountName="+ldap.EscapeFilter(n)+"))" {
			out.Entries = append(out.Entries, ldap.NewEntry("CN="+n+",DC=lab,DC=local", map[string][]string{"userAccountControl": {strconv.Itoa(u)}}))
		}
	}
	return out, nil
}

func (f *fakeAD) Modify(m *ldap.ModifyRequest) error {
	n := m.DN[3 : len(m.DN)-len(",DC=lab,DC=local")]
	v, _ := strconv.Atoi(m.Changes[0].Modification.Vals[0])
	f.uac[n] = v
	return nil
}

func (f *fakeAD) Close() error { return nil }

func TestB24ActiveDirectory(t *testing.T) {
	ad := &fakeAD{uac: map[string]int{"bob": 512, "old": 514}}
	defer func(d func(context.Context, *APIExecutor, Order) (adDir, error)) { adDial = d }(adDial)
	adDial = func(context.Context, *APIExecutor, Order) (adDir, error) { return ad, nil }
	ep := Endpoint{URL: "ldaps://dc.lab.local/DC=lab,DC=local", Protocol: ProtocolLDAP, BindDN: "CN=ghost-resp,OU=Svc,DC=lab,DC=local"}
	s, err := Settings{Responder: "r", Executor: ExecutorAPI, Enforcement: map[Action]string{ActionAccountDisable: "dc.lab.local"},
		Endpoints: map[Action]Endpoint{ActionAccountDisable: ep}}.Validate(rules)
	if err != nil {
		t.Fatal(err)
	}
	x, err := NewAPIExecutor(APIConfig{Settings: s, Tokens: map[Action]string{ActionAccountDisable: "pw"}, Egress: &fakeOpener{}, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	o := Order{RequestID: "resp-0123456789abcdef01234567", Action: ActionAccountDisable, Target: "dc.lab.local", Subject: `LAB\bob`, Duration: time.Hour}
	rc, err := x.Apply(ctx, o)
	if err != nil || ad.uac["bob"] != 514 || !refRE.MatchString(rc.Ref) {
		t.Fatalf("%v %d %q", err, ad.uac["bob"], rc.Ref)
	}
	if ok, err := x.Verify(ctx, o, rc); !ok || err != nil {
		t.Fatal("not confirmed")
	}
	o.Release = rc.Ref
	if err := x.Release(ctx, o); err != nil || ad.uac["bob"] != 512 {
		t.Fatalf("%v %d", err, ad.uac["bob"])
	}
	// An account already disabled stays disabled after the release.
	o2 := o
	o2.Subject, o2.Release = "old", ""
	rc, _ = x.Apply(ctx, o2)
	o2.Release = rc.Ref
	if err := x.Release(ctx, o2); err != nil || ad.uac["old"] != 514 {
		t.Fatalf("%v %d", err, ad.uac["old"])
	}
	// Filter injection and unknown accounts.
	o.Subject = "*)(cn=*"
	if _, err := x.Apply(ctx, o); err == nil {
		t.Fatal("unsafe account accepted")
	}
	o.Subject = "nobody"
	if _, err := x.Apply(ctx, o); err == nil {
		t.Fatal("unknown account applied")
	}
	// Active Directory applies account-disable only, and needs a bind DN.
	bad := []Settings{
		{Responder: "r", Executor: ExecutorAPI, Enforcement: map[Action]string{ActionSessionRevoke: "dc.lab.local"}, Endpoints: map[Action]Endpoint{ActionSessionRevoke: ep}},
		{Responder: "r", Executor: ExecutorAPI, Enforcement: map[Action]string{ActionAccountDisable: "dc.lab.local"}, Endpoints: map[Action]Endpoint{ActionAccountDisable: {URL: ep.URL, Protocol: ProtocolLDAP}}},
	}
	for i, b := range bad {
		if _, err := b.Validate(rules); err == nil {
			t.Fatalf("bad settings %d accepted", i)
		}
	}
}
