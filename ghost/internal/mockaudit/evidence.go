// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package mockaudit

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

// Journal is the part of the signed ledger the evidence store uses.
type Journal interface {
	Append(ctx context.Context, e audit.Event) (audit.Entry, error)
}

// Store keeps the documentary evidence encrypted (AES-256-GCM, Go
// standard library); every deposit and every access is journaled first.
type Store struct {
	dir     string
	aead    cipher.AEAD
	journal Journal
}

// MaxDocument bounds a document.
const MaxDocument = 64 << 20

// OpenStore opens the store with a 32-byte key (kept out of Git).
func OpenStore(dir string, key []byte, j Journal) (*Store, error) {
	if len(key) != 32 || j == nil {
		return nil, errors.New("mockaudit: a 32-byte key and a journal are required")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir, aead: g, journal: j}, nil
}

func (s *Store) path(id string) string { return filepath.Join(s.dir, id+".bin") }

// Put deposits a document's content and returns its SHA-256 (to record in
// the audit file). A new version replaces the stored content; the ledger
// keeps the digest of every version.
func (s *Store) Put(ctx context.Context, d Document, content []byte, who string) (string, error) {
	if !idRe.MatchString(d.ID) || who == "" {
		return "", errors.New("mockaudit: a document ID and the depositor are required")
	}
	if len(content) == 0 || len(content) > MaxDocument {
		return "", errors.New("mockaudit: empty or oversized document")
	}
	sum := sha256.Sum256(content)
	h := hex.EncodeToString(sum[:])
	if _, err := s.journal.Append(ctx, audit.Event{Time: time.Now().UTC(), Actor: who, Kind: "mockaudit.evidence.put", RequestID: d.ID,
		Data: map[string]string{"document": d.ID, "title": d.Title, "version": d.Version, "owner": d.Owner, "sha256": h}}); err != nil {
		return "", fmt.Errorf("mockaudit: not journaled, not kept: %w", err)
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	if err := os.WriteFile(s.path(d.ID), s.aead.Seal(nonce, nonce, content, []byte(d.ID+"\x00"+h)), 0o600); err != nil {
		return "", err
	}
	return h, nil
}

// Get reads a document; the access is journaled first, with its reason,
// and the content is checked against the digest of the audit file.
func (s *Store) Get(ctx context.Context, d Document, who, reason string) ([]byte, error) {
	if who == "" || reason == "" {
		return nil, errors.New("mockaudit: an access names who and why")
	}
	if _, err := s.journal.Append(ctx, audit.Event{Time: time.Now().UTC(), Actor: who, Kind: "mockaudit.evidence.access", RequestID: d.ID,
		Data: map[string]string{"document": d.ID, "reason": reason}}); err != nil {
		return nil, fmt.Errorf("mockaudit: access not journaled, refused: %w", err)
	}
	b, err := os.ReadFile(s.path(d.ID))
	if err != nil {
		return nil, err
	}
	n := s.aead.NonceSize()
	if len(b) < n {
		return nil, errors.New("mockaudit: stored document truncated")
	}
	plain, err := s.aead.Open(nil, b[:n], b[n:], []byte(d.ID+"\x00"+d.SHA256))
	if err != nil {
		return nil, errors.New("mockaudit: stored document altered or of another version")
	}
	return plain, nil
}
