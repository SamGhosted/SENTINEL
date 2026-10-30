package app

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

const pemPrivateKey = "PRIVATE KEY"

// LoadOrCreateKey returns the Ed25519 key stored at path, creating it (mode
// 0600, never overwriting) when the file does not exist. With an empty path
// the key is ephemeral: generated in memory and never written anywhere.
//
// The key is a development secret (D11, D12): path must lie outside the
// repository or under an ignored directory. created reports whether a new key
// was generated.
func LoadOrCreateKey(path string) (priv ed25519.PrivateKey, created bool, err error) {
	if path == "" {
		_, priv, err = ed25519.GenerateKey(rand.Reader)
		return priv, true, err
	}
	b, err := os.ReadFile(path) // #nosec G304 -- configured path
	if err == nil {
		priv, err = parsePrivateKey(path, b)
		return priv, false, err
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, err
	}
	_, priv, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, false, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, err
	}
	// O_EXCL: never replace a key another process created in the meantime.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304
	if err != nil {
		return nil, false, err
	}
	if err := pem.Encode(f, &pem.Block{Type: pemPrivateKey, Bytes: der}); err != nil {
		_ = f.Close()
		return nil, false, err
	}
	return priv, true, f.Close()
}

func parsePrivateKey(path string, data []byte) (ed25519.PrivateKey, error) {
	if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("app: signing key %s is accessible to group or others (want 0600)", path)
	}
	blk, _ := pem.Decode(data)
	if blk == nil || blk.Type != pemPrivateKey {
		return nil, fmt.Errorf("app: %s is not a PEM %q", path, pemPrivateKey)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("app: parse signing key: %w", err)
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("app: signing key is not Ed25519")
	}
	return priv, nil
}
