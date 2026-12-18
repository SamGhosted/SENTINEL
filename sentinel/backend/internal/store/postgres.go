// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package store

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schema string

// Postgres is a PostgreSQL Store.
type Postgres struct {
	pool *pgxpool.Pool
}

// OpenPostgres connects and applies the schema.
func OpenPostgres(ctx context.Context, url string) (*Postgres, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	if _, err := pool.Exec(ctx, schema); err != nil {
		pool.Close()
		return nil, err
	}
	return &Postgres{pool: pool}, nil
}

// Close releases the pool.
func (p *Postgres) Close() { p.pool.Close() }

// Reset deletes everything (tests only).
func (p *Postgres) Reset(ctx context.Context) error {
	_, err := p.pool.Exec(ctx, "TRUNCATE relay, relay_claims, sync_blobs, alerts, packs, chunks, accounts CASCADE")
	return err
}

func isUnique(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}

func isFK(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23503"
}

// RelayPut implements Store.
func (p *Postgres) RelayPut(ctx context.Context, tag, frame []byte, expires time.Time) error {
	var n int
	if err := p.pool.QueryRow(ctx, "SELECT count(*) FROM relay WHERE tag = $1", tag).Scan(&n); err != nil {
		return err
	}
	if n >= MaxBlobsPerTag {
		return ErrFull
	}
	sum := sha256.Sum256(frame)
	_, err := p.pool.Exec(ctx,
		"INSERT INTO relay (tag, sum, frame, expires) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
		tag, sum[:], frame, RoundExpiry(expires))
	return err
}

// RelayTake implements Store.
func (p *Postgres) RelayTake(ctx context.Context, tag []byte, max int) ([][]byte, error) {
	rows, err := p.pool.Query(ctx, `DELETE FROM relay WHERE (tag, sum) IN (
		SELECT tag, sum FROM relay WHERE tag = $1 ORDER BY seq LIMIT $2 FOR UPDATE SKIP LOCKED
	) RETURNING frame, seq`, tag, max)
	if err != nil {
		return nil, err
	}
	type item struct {
		f   []byte
		seq int64
	}
	var items []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.f, &it.seq); err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Preserve deposit order.
	for i := 1; i < len(items); i++ {
		for j := i; j > 0 && items[j].seq < items[j-1].seq; j-- {
			items[j], items[j-1] = items[j-1], items[j]
		}
	}
	out := make([][]byte, 0, len(items))
	for _, it := range items {
		out = append(out, it.f)
	}
	return out, nil
}

// RelayPurge implements Store.
func (p *Postgres) RelayPurge(ctx context.Context, now time.Time) (int64, error) {
	if _, err := p.pool.Exec(ctx, "DELETE FROM relay_claims WHERE expires <= $1", now); err != nil {
		return 0, err
	}
	t, err := p.pool.Exec(ctx, "DELETE FROM relay WHERE expires <= $1", now)
	return t.RowsAffected(), err
}

// ClaimTag implements Store (atomic upsert guarded by key / expiry).
func (p *Postgres) ClaimTag(ctx context.Context, tag, pub []byte, expires, now time.Time) error {
	t, err := p.pool.Exec(ctx, `INSERT INTO relay_claims (tag, pub, expires) VALUES ($1, $2, $3)
		ON CONFLICT (tag) DO UPDATE SET pub = EXCLUDED.pub, expires = EXCLUDED.expires
		WHERE relay_claims.pub = EXCLUDED.pub OR relay_claims.expires <= $4`, tag, pub, expires, now)
	if err != nil {
		return err
	}
	if t.RowsAffected() == 0 {
		return ErrConflict
	}
	return nil
}

// TagClaim implements Store.
func (p *Postgres) TagClaim(ctx context.Context, tag []byte, now time.Time) ([]byte, error) {
	var pub []byte
	err := p.pool.QueryRow(ctx, "SELECT pub FROM relay_claims WHERE tag = $1 AND expires > $2", tag, now).Scan(&pub)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return pub, err
}

// CreateAccount implements Store.
func (p *Postgres) CreateAccount(ctx context.Context, a Account) error {
	var parent any
	if a.ParentID != "" {
		parent = a.ParentID
	}
	_, err := p.pool.Exec(ctx,
		"INSERT INTO accounts (id, public_key, kind, parent_id, created_day) VALUES ($1, $2, $3, $4, $5)",
		a.ID, a.PublicKey, string(a.Kind), parent, a.CreatedDay.UTC().Truncate(24*time.Hour))
	switch {
	case isUnique(err):
		return ErrConflict
	case isFK(err):
		return ErrNotFound
	}
	return err
}

// GetAccount implements Store.
func (p *Postgres) GetAccount(ctx context.Context, id string) (Account, error) {
	var a Account
	var kind string
	var parent *string
	err := p.pool.QueryRow(ctx, "SELECT id, public_key, kind, parent_id, created_day FROM accounts WHERE id = $1", id).
		Scan(&a.ID, &a.PublicKey, &kind, &parent, &a.CreatedDay)
	if errors.Is(err, pgx.ErrNoRows) {
		return Account{}, ErrNotFound
	}
	a.Kind = Kind(kind)
	if parent != nil {
		a.ParentID = *parent
	}
	return a, err
}

// Children implements Store.
func (p *Postgres) Children(ctx context.Context, parentID string) ([]string, error) {
	rows, err := p.pool.Query(ctx, "SELECT id FROM accounts WHERE parent_id = $1 ORDER BY id", parentID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// SyncPut implements Store (compare-and-swap).
func (p *Postgres) SyncPut(ctx context.Context, accountID, name string, expect int64, blob []byte) (int64, error) {
	if len(blob) > MaxSyncBlob {
		return 0, ErrFull
	}
	if expect == 0 {
		_, err := p.pool.Exec(ctx,
			"INSERT INTO sync_blobs (account_id, name, version, blob) VALUES ($1, $2, 1, $3)", accountID, name, blob)
		if isUnique(err) {
			_, v, _ := p.SyncGet(ctx, accountID, name)
			return v, ErrConflict
		}
		if isFK(err) {
			return 0, ErrNotFound
		}
		return 1, err
	}
	t, err := p.pool.Exec(ctx,
		"UPDATE sync_blobs SET version = version + 1, blob = $4 WHERE account_id = $1 AND name = $2 AND version = $3",
		accountID, name, expect, blob)
	if err != nil {
		return 0, err
	}
	if t.RowsAffected() == 0 {
		_, v, _ := p.SyncGet(ctx, accountID, name)
		return v, ErrConflict
	}
	return expect + 1, nil
}

// SyncGet implements Store.
func (p *Postgres) SyncGet(ctx context.Context, accountID, name string) ([]byte, int64, error) {
	var b []byte
	var v int64
	err := p.pool.QueryRow(ctx, "SELECT blob, version FROM sync_blobs WHERE account_id = $1 AND name = $2", accountID, name).Scan(&b, &v)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, ErrNotFound
	}
	return b, v, err
}

// SaveAlert implements Store.
func (p *Postgres) SaveAlert(ctx context.Context, a StoredAlert) (bool, error) {
	t, err := p.pool.Exec(ctx,
		"INSERT INTO alerts (country, source_key, envelope, expires) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
		a.Country, a.SourceKey, a.Envelope, a.Expires)
	return t.RowsAffected() == 1, err
}

// ActiveAlerts implements Store.
func (p *Postgres) ActiveAlerts(ctx context.Context, country string, now time.Time) ([]StoredAlert, error) {
	rows, err := p.pool.Query(ctx,
		"SELECT country, source_key, envelope, expires FROM alerts WHERE country = $1 AND expires > $2 ORDER BY source_key",
		country, now)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (StoredAlert, error) {
		var a StoredAlert
		err := r.Scan(&a.Country, &a.SourceKey, &a.Envelope, &a.Expires)
		return a, err
	})
}

// PurgeAlerts implements Store.
func (p *Postgres) PurgeAlerts(ctx context.Context, now time.Time) (int64, error) {
	t, err := p.pool.Exec(ctx, "DELETE FROM alerts WHERE expires <= $1", now)
	return t.RowsAffected(), err
}

// PutPack implements Store (strictly increasing version).
func (p *Postgres) PutPack(ctx context.Context, country string, version int64, manifest []byte) error {
	t, err := p.pool.Exec(ctx, `INSERT INTO packs (country, version, manifest) VALUES ($1, $2, $3)
		ON CONFLICT (country) DO UPDATE SET version = EXCLUDED.version, manifest = EXCLUDED.manifest
		WHERE packs.version < EXCLUDED.version`, country, version, manifest)
	if err != nil {
		return err
	}
	if t.RowsAffected() == 0 {
		return ErrConflict
	}
	return nil
}

// LatestPack implements Store.
func (p *Postgres) LatestPack(ctx context.Context, country string) (int64, []byte, error) {
	var v int64
	var m []byte
	err := p.pool.QueryRow(ctx, "SELECT version, manifest FROM packs WHERE country = $1", country).Scan(&v, &m)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, ErrNotFound
	}
	return v, m, err
}

// PutChunk implements Store.
func (p *Postgres) PutChunk(ctx context.Context, hash string, data []byte) error {
	_, err := p.pool.Exec(ctx, "INSERT INTO chunks (hash, data) VALUES ($1, $2) ON CONFLICT DO NOTHING", hash, data)
	return err
}

// GetChunk implements Store.
func (p *Postgres) GetChunk(ctx context.Context, hash string) ([]byte, error) {
	var d []byte
	err := p.pool.QueryRow(ctx, "SELECT data FROM chunks WHERE hash = $1", hash).Scan(&d)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return d, err
}
