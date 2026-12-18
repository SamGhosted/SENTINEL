// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package credbroker

import (
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/vault"
)

// fakeStore is an in-memory vault stand-in.
type fakeStore map[string]vault.Entry

func (f fakeStore) Get(id string) (vault.Entry, error) {
	e, ok := f[id]
	if !ok {
		return vault.Entry{}, errNotFound
	}
	return e, nil
}

var errNotFound = errorString("not found")

type errorString string

func (e errorString) Error() string { return string(e) }

const secretToken = "WITNESS-A-SESSION-TOKEN-DO-NOT-LEAK"

func store() fakeStore {
	return fakeStore{
		"witness-a": {ID: "witness-a", Kind: "http", Scope: []string{"app.preprod.example", "10.66.0.0/24"},
			Secret: &vault.Secret{Token: secretToken}},
		"witness-basic": {ID: "witness-basic", Kind: "http", Scope: []string{"app.preprod.example"},
			Secret: &vault.Secret{Username: "alice", Password: "pw"}},
		"empty": {ID: "empty", Kind: "http", Scope: []string{"app.preprod.example"}, Secret: &vault.Secret{}},
	}
}

func TestResolveBearerAppliesWithoutLeaking(t *testing.T) {
	r := NewVaultResolver(store())
	inj, err := r.Resolve("witness-a", "app.preprod.example")
	if err != nil {
		t.Fatal(err)
	}
	if d := inj.Describe(); d.Scheme != "bearer" || d.Host != "app.preprod.example" {
		t.Fatalf("descriptor = %+v", d)
	}
	// The value appears only inside Apply's callback, never in the descriptor
	// or the audit data.
	var gotName, gotVal string
	inj.Apply(func(name, value string) { gotName, gotVal = name, value })
	if gotName != "Authorization" || gotVal != "Bearer "+secretToken {
		t.Fatalf("applied header = %q: %q", gotName, gotVal)
	}
	for k, v := range AuditData(inj.Describe()) {
		if strings.Contains(v, secretToken) {
			t.Fatalf("audit field %q leaked the token", k)
		}
	}
}

func TestResolveBasic(t *testing.T) {
	r := NewVaultResolver(store())
	inj, err := r.Resolve("witness-basic", "app.preprod.example")
	if err != nil {
		t.Fatal(err)
	}
	var val string
	inj.Apply(func(_, v string) { val = v })
	// base64("alice:pw")
	if val != "Basic YWxpY2U6cHc=" {
		t.Fatalf("basic header = %q", val)
	}
}

func TestResolveFailsClosed(t *testing.T) {
	r := NewVaultResolver(store())
	cases := []struct {
		name, handle, host string
		want               error
	}{
		{"unknown handle", "nope", "app.preprod.example", ErrUnknownHandle},
		{"host out of scope", "witness-a", "other.example", ErrOutOfScope},
		{"ip out of scope", "witness-a", "10.67.0.5", ErrOutOfScope},
		{"empty secret", "empty", "app.preprod.example", ErrNoCredential},
	}
	for _, c := range cases {
		if _, err := r.Resolve(c.handle, c.host); err != c.want {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
}

func TestResolveIPScopeByCIDR(t *testing.T) {
	r := NewVaultResolver(store())
	if _, err := r.Resolve("witness-a", "10.66.0.20"); err != nil {
		t.Fatalf("an IP within the scoped CIDR must resolve: %v", err)
	}
}

func TestResolveRequiresHandleAndHost(t *testing.T) {
	r := NewVaultResolver(store())
	if _, err := r.Resolve("", "h"); err == nil {
		t.Fatal("empty handle must be refused")
	}
	if _, err := r.Resolve("witness-a", ""); err == nil {
		t.Fatal("empty host must be refused")
	}
}
