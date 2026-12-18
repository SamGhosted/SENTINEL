// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package store persists the backend state. Two implementations share the
// same contract tests: in memory (tests, development) and PostgreSQL.
//
// Data minimization (architecture §9): the relay keeps only a pseudonymous
// tag, an opaque sealed frame and an expiry rounded to the hour; accounts
// keep a public key, a kind and a creation day; sync blobs are end-to-end
// encrypted and opaque. No IP address, no content, no contact graph.
package store

import (
	"context"
	"errors"
	"time"
)

// Errors.
var (
	ErrNotFound = errors.New("store: not found")
	ErrConflict = errors.New("store: conflict")
	ErrFull     = errors.New("store: quota exceeded")
)

// Limits.
const (
	MaxBlobsPerTag = 256
	MaxSyncBlob    = 1 << 20
)

// Kind of account.
type Kind string

// Account kinds.
const (
	Adult Kind = "adult"
	Minor Kind = "minor"
)

// Account is a server account (optional for SENTINEL users).
type Account struct {
	ID         string // hex of the first 16 bytes of SHA-256(public key)
	PublicKey  []byte // Ed25519
	Kind       Kind
	ParentID   string // for minors: the approving parent
	CreatedDay time.Time
}

// StoredAlert is a signed alert ready to be served.
type StoredAlert struct {
	Country   string
	SourceKey string // sender + "/" + original identifier (idempotence)
	Envelope  []byte
	Expires   time.Time
}

// Store is the persistence contract.
type Store interface {
	RelayPut(ctx context.Context, tag []byte, frame []byte, expires time.Time) error
	RelayTake(ctx context.Context, tag []byte, max int) ([][]byte, error)
	RelayPurge(ctx context.Context, now time.Time) (int64, error)
	// ClaimTag binds a tag to a public key until expires. The first claim
	// wins; re-claiming with the same key extends it; another key gets
	// ErrConflict while the claim is active.
	ClaimTag(ctx context.Context, tag, pub []byte, expires, now time.Time) error
	// TagClaim returns the active claim key of a tag.
	TagClaim(ctx context.Context, tag []byte, now time.Time) ([]byte, error)

	CreateAccount(ctx context.Context, a Account) error
	GetAccount(ctx context.Context, id string) (Account, error)
	Children(ctx context.Context, parentID string) ([]string, error)

	SyncPut(ctx context.Context, accountID, name string, expectVersion int64, blob []byte) (int64, error)
	SyncGet(ctx context.Context, accountID, name string) ([]byte, int64, error)

	SaveAlert(ctx context.Context, a StoredAlert) (bool, error)
	ActiveAlerts(ctx context.Context, country string, now time.Time) ([]StoredAlert, error)
	PurgeAlerts(ctx context.Context, now time.Time) (int64, error)

	PutPack(ctx context.Context, country string, version int64, manifest []byte) error
	LatestPack(ctx context.Context, country string) (int64, []byte, error)
	PutChunk(ctx context.Context, hash string, data []byte) error
	GetChunk(ctx context.Context, hash string) ([]byte, error)
}

// RoundExpiry rounds an expiry up to the hour (less precise metadata).
func RoundExpiry(t time.Time) time.Time {
	return t.UTC().Truncate(time.Hour).Add(time.Hour)
}
