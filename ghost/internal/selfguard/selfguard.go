// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package selfguard watches GHOST itself (evolution E7,
// docs/ghost/CONSOLE-INSTANCE.md): the programs of the installation
// against the signed manifest of the version, and the instance's
// resources. Signatures use the Go standard library (Ed25519).
package selfguard

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

// ManifestFormat names a release manifest.
const ManifestFormat = "ghost.manifest.v1"

// File is one program of the release.
type File struct {
	Path   string `json:"path"` // as installed, e.g. /usr/local/bin/ghostd
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Manifest lists the programs of a version, signed by the release key.
type Manifest struct {
	Format    string `json:"format"`
	Version   string `json:"version"`
	Built     string `json:"built"`
	Files     []File `json:"files"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

func (m Manifest) message() []byte {
	c := m
	c.Signature = ""
	b, _ := json.Marshal(c)
	return append([]byte("ghost/manifest/v1\x00"), b...)
}

func digestFile(p string) (string, int64, error) {
	f, err := os.Open(p) // #nosec G304 -- program path of the installation
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// Build hashes the programs and signs the manifest.
func Build(version string, paths []string, priv ed25519.PrivateKey, now time.Time) (Manifest, error) {
	if version == "" || len(paths) == 0 {
		return Manifest{}, errors.New("selfguard: a version and programs are required")
	}
	m := Manifest{Format: ManifestFormat, Version: version, Built: now.UTC().Format(time.RFC3339), KeyID: audit.KeyIDOf(priv.Public().(ed25519.PublicKey))}
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return Manifest{}, err
		}
		h, n, err := digestFile(abs)
		if err != nil {
			return Manifest{}, err
		}
		m.Files = append(m.Files, File{Path: abs, SHA256: h, Size: n})
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, m.message()))
	return m, nil
}

// Open verifies a manifest's signature with a trusted release key.
func Open(raw []byte, pub ed25519.PublicKey) (Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil || m.Format != ManifestFormat {
		return Manifest{}, errors.New("selfguard: not a release manifest")
	}
	if m.KeyID != audit.KeyIDOf(pub) {
		return Manifest{}, errors.New("selfguard: manifest signed by another key")
	}
	sig, err := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil || !pqsig.VerifyAny(pub, "ghost.selfguard.v1", m.message(), sig) {
		return Manifest{}, errors.New("selfguard: invalid manifest signature")
	}
	return m, nil
}

// FileState is the check of one program.
type FileState struct {
	Path   string `json:"path"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// Check compares the installed programs to the manifest.
func Check(m Manifest) []FileState {
	var out []FileState
	for _, f := range m.Files {
		st := FileState{Path: f.Path}
		h, n, err := digestFile(f.Path)
		switch {
		case err != nil:
			st.Detail = "illisible : " + err.Error()
		case h != f.SHA256 || n != f.Size:
			st.Detail = fmt.Sprintf("empreinte différente de celle de la version %s (programme modifié ou remplacé)", m.Version)
		default:
			st.OK, st.Detail = true, "conforme à la version "+m.Version
		}
		out = append(out, st)
	}
	return out
}

// BuildHybrid is Build signed post-quantum; Open verifies it with the
// hybrid public key bytes.
func BuildHybrid(version string, paths []string, k *pqsig.PrivateKey, now time.Time) (Manifest, error) {
	// Build with a throwaway classical key, then re-sign: the file list
	// and hashes come from one code path.
	_, tmp, err := ed25519.GenerateKey(nil)
	if err != nil {
		return Manifest{}, err
	}
	m, err := Build(version, paths, tmp, now)
	if err != nil {
		return Manifest{}, err
	}
	m.KeyID, m.Signature = audit.KeyIDOf(k.Public().Bytes()), ""
	sig, err := k.Sign("ghost.selfguard.v1", m.message())
	if err != nil {
		return Manifest{}, err
	}
	m.Signature = base64.StdEncoding.EncodeToString(sig)
	return m, nil
}
