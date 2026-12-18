// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package credbroker

import (
	"errors"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vault"
)

type fakeInjector struct{ name, value string }

func (f fakeInjector) Apply(set func(name, value string)) { set(f.name, f.value) }
func (f fakeInjector) Describe() Descriptor               { return Descriptor{} }

type fakeResolver struct {
	wantHandle, wantHost string
	inj                  Injector
	err                  error
}

func (f fakeResolver) Resolve(handle, host string) (Injector, error) {
	if handle != f.wantHandle || host != f.wantHost {
		return nil, errors.New("mismatch")
	}
	return f.inj, f.err
}

func req(params map[string]string, targets ...string) model.ActionRequest {
	return model.ActionRequest{Params: params, Targets: targets, Level: model.L5}
}

func TestRequestResolver(t *testing.T) {
	r := fakeResolver{wantHandle: "h1", wantHost: "api.example", inj: fakeInjector{"Authorization", "Bearer x"}}
	res := RequestResolver(r, DefaultHandleParam, "host")

	// Handle + host in params → resolved header (the target is in scope too).
	name, value, ok := res(req(map[string]string{DefaultHandleParam: "h1", "host": "api.example"}, "api.example"))
	if !ok || name != "Authorization" || value != "Bearer x" {
		t.Fatalf("resolved = %q,%q,%v", name, value, ok)
	}

	// Host falls back to the first target.
	if _, _, ok := res(req(map[string]string{DefaultHandleParam: "h1"}, "api.example")); !ok {
		t.Fatal("host should fall back to the first target")
	}

	// No handle → not applicable (fail closed).
	if _, _, ok := res(req(map[string]string{"host": "api.example"})); ok {
		t.Fatal("no handle must yield ok=false")
	}

	// No host at all → fail closed.
	if _, _, ok := res(req(map[string]string{DefaultHandleParam: "h1"})); ok {
		t.Fatal("no host must yield ok=false")
	}
}

func TestRequestResolverFailClosed(t *testing.T) {
	// Resolution error → fail closed.
	r := fakeResolver{wantHandle: "h1", wantHost: "api.example", err: errors.New("x"), inj: fakeInjector{"a", "b"}}
	res := RequestResolver(r, DefaultHandleParam, "host")
	if _, _, ok := res(req(map[string]string{DefaultHandleParam: "h1", "host": "api.example"})); ok {
		t.Fatal("a resolution error must yield ok=false")
	}
	// Nil resolver → fail closed.
	if _, _, ok := RequestResolver(nil, DefaultHandleParam, "host")(req(map[string]string{DefaultHandleParam: "h1", "host": "h"})); ok {
		t.Fatal("a nil resolver must yield ok=false")
	}
}

func TestRequestResolverChecksEveryTarget(t *testing.T) {
	st := fakeStore{"h": {ID: "h", Scope: []string{"app.example", "10.0.0.5/32"}, Secret: &vault.Secret{Token: "t"}}}
	f := RequestResolver(NewVaultResolver(st), DefaultHandleParam, "host")
	in := model.ActionRequest{Level: model.L5, Targets: []string{"10.0.0.5/32"}, Params: map[string]string{DefaultHandleParam: "h", "host": "app.example"}}
	if _, _, ok := f(in); !ok {
		t.Fatal("in-scope target refused")
	}
	l3 := in
	l3.Level = model.L3
	if _, _, ok := f(l3); ok {
		t.Fatal("credential given to a level-3 request")
	}
	wide := model.ActionRequest{Level: model.L5, Targets: []string{"10.0.0.0/24"}, Params: map[string]string{DefaultHandleParam: "h", "host": "app.example"}}
	if _, _, ok := f(wide); ok {
		t.Fatal("credential sent to a whole range outside its scope")
	}
}
