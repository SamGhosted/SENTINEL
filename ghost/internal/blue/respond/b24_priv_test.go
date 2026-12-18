// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

const (
	tGroup = "11111111-2222-3333-4444-555555555555"
	tUser  = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
)

func TestB24PrivilegeGraph(t *testing.T) {
	var mu sync.Mutex
	member := true
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		p := r.URL.Path
		switch {
		case r.Method == http.MethodGet && p == "/v1.0/users/alice@example.org":
			_, _ = w.Write([]byte(`{"id":"` + tUser + `"}`))
		case r.Method == http.MethodDelete && p == "/v1.0/groups/"+tGroup+"/members/"+tUser+"/$ref":
			if !member {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			member = false
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && p == "/v1.0/groups/"+tGroup+"/members/$ref":
			member = true
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && p == "/v1.0/users/alice@example.org/memberOf/"+tGroup:
			if member {
				_, _ = w.Write([]byte(`{"id":"` + tGroup + `"}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	ep := Endpoint{URL: "https://example.com:" + u.Port() + "/v1.0", Protocol: ProtocolGraph, Group: tGroup}
	s, err := Settings{Responder: "r", Executor: ExecutorAPI, Enforcement: map[Action]string{ActionPrivilegeRemove: "example.com"},
		Endpoints: map[Action]Endpoint{ActionPrivilegeRemove: ep}}.Validate(rules)
	if err != nil {
		t.Fatal(err)
	}
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	x, err := NewAPIExecutor(APIConfig{Settings: s, Tokens: map[Action]string{ActionPrivilegeRemove: "tok"},
		Egress: &fakeOpener{port: u.Port()}, Clock: clock, roots: roots, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	o := Order{RequestID: "resp-0123456789abcdef01234567", Action: ActionPrivilegeRemove, Target: "example.com", Subject: "alice@example.org",
		Duration: time.Hour, Token: model.ExecutionToken{Addresses: []string{"127.0.0.1"}}}
	rc, err := x.Apply(ctx, o)
	if err != nil || member {
		t.Fatal(err, member)
	}
	if ok, err := x.Verify(ctx, o, rc); !ok || err != nil {
		t.Fatal("removal not confirmed", err)
	}
	o.Release = rc.Ref
	if err := x.Release(ctx, o); err != nil || !member {
		t.Fatal(err, member)
	}
	// The group is required, and only privilege-remove takes one.
	for i, b := range []Settings{
		{Responder: "r", Executor: ExecutorAPI, Enforcement: map[Action]string{ActionPrivilegeRemove: "example.com"}, Endpoints: map[Action]Endpoint{ActionPrivilegeRemove: {URL: ep.URL, Protocol: ProtocolGraph}}},
		{Responder: "r", Executor: ExecutorAPI, Enforcement: map[Action]string{ActionAccountDisable: "example.com"}, Endpoints: map[Action]Endpoint{ActionAccountDisable: ep}},
		{Responder: "r", Executor: ExecutorAPI, Enforcement: map[Action]string{ActionPrivilegeRemove: "example.com"}, Endpoints: map[Action]Endpoint{ActionPrivilegeRemove: {URL: ep.URL, Protocol: ProtocolGraph, Group: "../x"}}},
	} {
		if _, err := b.Validate(rules); err == nil {
			t.Fatalf("bad settings %d accepted", i)
		}
	}
}

// fakeADGroup adds group membership to fakeAD.
type fakeADGroup struct {
	*fakeAD
	members map[string]bool
}

func (f *fakeADGroup) Search(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if r.Scope == ldap.ScopeBaseObject {
		dn := strings.TrimSuffix(strings.TrimPrefix(r.Filter, "(member="), ")")
		if f.members[dn] {
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry(r.BaseDN, nil)}}, nil
		}
		return &ldap.SearchResult{}, nil
	}
	return f.fakeAD.Search(r)
}

func (f *fakeADGroup) Modify(m *ldap.ModifyRequest) error {
	c := m.Changes[0]
	f.members[c.Modification.Vals[0]] = c.Operation == ldap.AddAttribute
	return nil
}

func TestB24PrivilegeAD(t *testing.T) {
	bob := "CN=bob,DC=lab,DC=local"
	ad := &fakeADGroup{&fakeAD{uac: map[string]int{"bob": 512, "eve": 512}}, map[string]bool{bob: true}}
	defer func(d func(context.Context, *APIExecutor, Order) (adDir, error)) { adDial = d }(adDial)
	adDial = func(context.Context, *APIExecutor, Order) (adDir, error) { return ad, nil }
	ep := Endpoint{URL: "ldaps://dc.lab.local/DC=lab,DC=local", Protocol: ProtocolLDAP, BindDN: "CN=ghost,DC=lab,DC=local", Group: "CN=Domain Admins,CN=Users,DC=lab,DC=local"}
	s, err := Settings{Responder: "r", Executor: ExecutorAPI, Enforcement: map[Action]string{ActionPrivilegeRemove: "dc.lab.local"},
		Endpoints: map[Action]Endpoint{ActionPrivilegeRemove: ep}}.Validate(rules)
	if err != nil {
		t.Fatal(err)
	}
	x, _ := NewAPIExecutor(APIConfig{Settings: s, Tokens: map[Action]string{ActionPrivilegeRemove: "pw"}, Egress: &fakeOpener{}, Clock: clock})
	o := Order{RequestID: "resp-0123456789abcdef01234567", Action: ActionPrivilegeRemove, Target: "dc.lab.local", Subject: "bob", Duration: time.Hour}
	rc, err := x.Apply(ctx, o)
	if err != nil || ad.members[bob] {
		t.Fatal(err)
	}
	if ok, _ := x.Verify(ctx, o, rc); !ok {
		t.Fatal("not confirmed")
	}
	o.Release = rc.Ref
	if err := x.Release(ctx, o); err != nil || !ad.members[bob] {
		t.Fatal("not put back", err)
	}
	// Not a member before: never added by the release.
	o2 := Order{RequestID: "resp-0123456789abcdef01234568", Action: ActionPrivilegeRemove, Target: "dc.lab.local", Subject: "eve", Duration: time.Hour}
	rc, _ = x.Apply(ctx, o2)
	o2.Release = rc.Ref
	if err := x.Release(ctx, o2); err != nil || ad.members["CN=eve,DC=lab,DC=local"] {
		t.Fatal("eve added to the group")
	}
}
