package vault

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVaultRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "v.json")
	v, err := Open(p, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put(Entry{ID: "lnx-ssh", Kind: KindSSH, Label: "SSH labo", Scope: []string{"10.66.0.0/24"}},
		Secret{Username: "roott", Password: "s3cret"}); err != nil {
		t.Fatal(err)
	}
	// Listing never carries the secret.
	for _, e := range v.List() {
		if e.Secret != nil {
			t.Fatal("listing leaked a secret")
		}
	}
	// Reopen with the right passphrase and read the secret back.
	v2, err := Open(p, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	got, err := v2.Get("lnx-ssh")
	if err != nil || got.Secret == nil || got.Secret.Password != "s3cret" || got.Secret.Username != "roott" {
		t.Fatalf("get: %+v %v", got, err)
	}
	// Wrong passphrase is refused.
	if _, err := Open(p, "wrong"); err != ErrPassphrase {
		t.Fatalf("wrong passphrase not refused: %v", err)
	}
	// Delete.
	if err := v2.Delete("lnx-ssh"); err != nil {
		t.Fatal(err)
	}
	if _, err := v2.Get("lnx-ssh"); err == nil {
		t.Fatal("deleted credential still readable")
	}
}

func TestScopeRequired(t *testing.T) {
	v, _ := Open(filepath.Join(t.TempDir(), "v.json"), "pw")
	if err := v.Put(Entry{ID: "x", Kind: KindSSH, Label: "l"}, Secret{}); err == nil {
		t.Fatal("empty scope accepted")
	}
}

func TestCiphertextNotPlain(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "v.json")
	v, _ := Open(p, "pw")
	_ = v.Put(Entry{ID: "a", Kind: KindSSH, Label: "l", Scope: []string{"h"}}, Secret{Password: "TOPSECRETvalue"})
	raw, _ := readFile(p)
	if contains(raw, "TOPSECRETvalue") {
		t.Fatal("secret stored in clear")
	}
}

func readFile(p string) (string, error) {
	b, err := os.ReadFile(p)
	return string(b), err
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }
