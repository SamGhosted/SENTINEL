// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package app

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	pemPrivateKey = "PRIVATE KEY"
	// maxKeyFile bounds the key file read: a PKCS#8 Ed25519 PEM is ~120 bytes.
	maxKeyFile = 4 << 10
	// ignoredKeyDir is the development directory .gitignore excludes.
	ignoredKeyDir = ".ghost-dev"
)

// ignoredKeyExts are key file extensions .gitignore excludes everywhere.
// TestGitignoreCoversKeyPatterns keeps this list and .gitignore in step.
var ignoredKeyExts = []string{".key", ".pem"}

// errKeyPathLooksLikeKey deliberately does not quote the path: it may be the
// secret itself.
var errKeyPathLooksLikeKey = errors.New("app: signing key path is not a file path (key material or control characters?); give the path of the key file, never the key itself")

// LoadOrCreateKey returns the Ed25519 key stored at path, creating it (mode
// 0600, never overwriting) when the file does not exist. With an empty path
// the key is ephemeral: generated in memory and never written anywhere.
//
// The key is a development secret (D11, D12). The file must be a regular
// file readable by its owner only, in a directory others cannot write to.
// Inside a Git work tree, path must be one .gitignore excludes (under
// .ghost-dev/, or ending in .key or .pem): a key Git could track is refused,
// on creation and on load. created reports whether a new key was generated.
func LoadOrCreateKey(path string) (priv ed25519.PrivateKey, created bool, err error) {
	if path == "" {
		_, priv, err = ed25519.GenerateKey(rand.Reader)
		return priv, true, err
	}
	if err := checkKeyPath(path); err != nil {
		return nil, false, err
	}
	f, err := os.Open(path) // #nosec G304 -- configured path, checked above
	if err == nil {
		defer func() { _ = f.Close() }()
		if err := checkKeyDir(filepath.Dir(path)); err != nil {
			return nil, false, err
		}
		priv, err = readPrivateKey(path, f)
		return priv, false, err
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, err
	}
	priv, err = createKey(path)
	return priv, err == nil, err
}

func createKey(path string) (ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := checkKeyDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	// O_EXCL: never replace a key another process created in the meantime,
	// nor write through a symlink planted at path.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- checked path
	if err != nil {
		return nil, err
	}
	if err := pem.Encode(f, &pem.Block{Type: pemPrivateKey, Bytes: der}); err != nil {
		_ = f.Close()
		return nil, err
	}
	// A key lost in a crash would orphan every checkpoint it signed.
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return nil, err
	}
	return priv, f.Close()
}

// checkKeyPath refuses what cannot be a key file path (a pasted key, control
// characters) and, inside a Git work tree, a path .gitignore would not
// exclude.
func checkKeyPath(path string) error {
	if strings.Contains(path, "-----") || strings.ContainsFunc(path, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return errKeyPathLooksLikeKey
	}
	if looksLikeBase64Key(path) {
		return errKeyPathLooksLikeKey
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	root, ok := gitRoot(filepath.Dir(abs))
	if !ok || gitIgnoredKeyPath(root, abs) {
		return nil
	}
	return fmt.Errorf("app: signing key %s is inside the Git work tree %s and not excluded by .gitignore (D12): "+
		"put it under %s/, give it a .key or .pem extension, or keep it outside the repository", path, root, ignoredKeyDir)
}

// looksLikeBase64Key spots a base64 key body given as the path: once a
// trailing extension is removed, the whole string decodes as standard base64
// to at least 32 bytes and either starts like a PKCS#8 Ed25519 key (DER
// 30 2e 02 01, "MC4C") or ends with base64 padding. Ordinary paths do not.
func looksLikeBase64Key(path string) bool {
	s := strings.TrimSuffix(path, filepath.Ext(path))
	if len(s) < 44 || !(strings.HasPrefix(s, "MC4C") || strings.HasSuffix(s, "=")) {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) >= 32
}

// gitRoot returns the nearest ancestor of dir (dir included) holding .git.
func gitRoot(dir string) (string, bool) {
	for {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return dir, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}

func gitIgnoredKeyPath(root, abs string) bool {
	ext := filepath.Ext(abs)
	for _, e := range ignoredKeyExts {
		if ext == e {
			return true
		}
	}
	rel, err := filepath.Rel(root, filepath.Dir(abs))
	if err != nil {
		return false
	}
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == ignoredKeyDir {
			return true
		}
	}
	return false
}

// checkKeyDir refuses a key directory others can write to: they could swap
// the key for one of theirs.
func checkKeyDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("app: signing key directory %s is writable by group or others (want 0700)", dir)
	}
	return nil
}

// readPrivateKey checks the opened file itself (no race with a swap of the
// path) and parses it.
func readPrivateKey(path string, f *os.File) (ed25519.PrivateKey, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("app: signing key %s is not a regular file", path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("app: signing key %s is accessible to group or others (want 0600)", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxKeyFile {
		return nil, fmt.Errorf("app: signing key %s is larger than %d bytes", path, maxKeyFile)
	}
	blk, _ := pem.Decode(data)
	if blk == nil || blk.Type != pemPrivateKey {
		return nil, fmt.Errorf("app: %s is not a PEM %q", path, pemPrivateKey)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("app: parse signing key %s: %w", path, err)
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("app: signing key %s is not Ed25519", path)
	}
	return priv, nil
}
