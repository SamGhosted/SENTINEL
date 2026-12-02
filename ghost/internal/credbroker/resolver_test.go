package credbroker

import (
	"errors"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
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
	return model.ActionRequest{Params: params, Targets: targets}
}

func TestRequestResolver(t *testing.T) {
	r := fakeResolver{wantHandle: "h1", wantHost: "api.example", inj: fakeInjector{"Authorization", "Bearer x"}}
	res := RequestResolver(r, DefaultHandleParam, "host")

	// Handle + host in params → resolved header.
	name, value, ok := res(req(map[string]string{DefaultHandleParam: "h1", "host": "api.example"}))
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
