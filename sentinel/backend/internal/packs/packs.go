// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package packs is the country pack factory: it builds a manifest from a
// directory, signs it with a pack signer key (certified by the root during
// the key ceremony) and publishes manifest and chunks. The format is the one
// verified by sentinel-pack on phones.
package packs

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/store"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/wire"
)

// Chunk is the delta-update chunk size (must match sentinel-pack).
const Chunk = 64 * 1024

// MaxFiles bounds a pack.
const MaxFiles = 1024

var segment = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// FileEntry mirrors sentinel_pack::manifest::FileEntry.
type FileEntry struct {
	Path   string   `json:"path"`
	Size   uint64   `json:"size"`
	SHA256 string   `json:"sha256"`
	Chunks []string `json:"chunks"`
}

// Manifest mirrors sentinel_pack::manifest::Manifest.
type Manifest struct {
	Country   string      `json:"country"`
	Version   uint64      `json:"version"`
	CreatedAt uint64      `json:"created_at"`
	Files     []FileEntry `json:"files"`
}

// ValidPath mirrors sentinel_pack::manifest::valid_path.
func ValidPath(p string) bool {
	if p == "" || len(p) > 200 || p[0] == '/' {
		return false
	}
	for _, seg := range splitSlash(p) {
		if seg == "" || seg == "." || seg == ".." || !segment.MatchString(seg) {
			return false
		}
	}
	return true
}

func splitSlash(p string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(p); i++ {
		if i == len(p) || p[i] == '/' {
			out = append(out, p[start:i])
			start = i + 1
		}
	}
	return out
}

// Build reads every regular file under dir.
func Build(dir, country string, version, createdAt uint64) (*Manifest, map[string][]byte, error) {
	if len(country) != 2 || version == 0 {
		return nil, nil, errors.New("packs: country/version")
	}
	m := &Manifest{Country: country, Version: version, CreatedAt: createdAt}
	chunks := map[string][]byte{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return errors.New("packs: symlinks are not allowed")
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !ValidPath(rel) {
			return errors.New("packs: invalid path " + rel)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		fe := FileEntry{Path: rel, Size: uint64(len(data)), SHA256: hex.EncodeToString(sum[:]), Chunks: []string{}}
		for i := 0; i < len(data); i += Chunk {
			c := data[i:min(i+Chunk, len(data))]
			cs := sha256.Sum256(c)
			h := hex.EncodeToString(cs[:])
			fe.Chunks = append(fe.Chunks, h)
			chunks[h] = c
		}
		m.Files = append(m.Files, fe)
		if len(m.Files) > MaxFiles {
			return errors.New("packs: too many files")
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	if len(m.Files) == 0 {
		return nil, nil, errors.New("packs: empty pack")
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	return m, chunks, nil
}

// Sign produces "SPK1" | u16 len | signer cert | u32 len | manifest | sig.
// signerCert is the root-signed "SPC1" certificate from the key ceremony.
func Sign(m *Manifest, signerCert []byte, key ed25519.PrivateKey) ([]byte, error) {
	if len(signerCert) < 6 || string(signerCert[:4]) != "SPC1" || len(signerCert) > 65535 {
		return nil, errors.New("packs: invalid signer certificate")
	}
	body, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	cs := sha256.Sum256(signerCert)
	sig, err := wire.Sign(key, wire.LabelPackManifest, append(cs[:], body...))
	if err != nil {
		return nil, err
	}
	out := []byte("SPK1")
	out = binary.BigEndian.AppendUint16(out, uint16(len(signerCert)))
	out = append(out, signerCert...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(body)))
	out = append(out, body...)
	return append(out, sig...), nil
}

// Publish stores chunks then the manifest (refused if not newer).
func Publish(ctx context.Context, s store.Store, m *Manifest, signed []byte, chunks map[string][]byte) error {
	for h, c := range chunks {
		if err := s.PutChunk(ctx, h, c); err != nil {
			return err
		}
	}
	return s.PutPack(ctx, m.Country, int64(m.Version), signed)
}
