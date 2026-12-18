// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package store

import (
	"context"
	"crypto/sha256"
	"sort"
	"sync"
	"time"
)

type relayItem struct {
	frame   []byte
	sum     [32]byte
	expires time.Time
}

type syncItem struct {
	blob    []byte
	version int64
}

// Memory is an in-memory Store.
type Memory struct {
	mu       sync.Mutex
	relay    map[string][]relayItem
	accounts map[string]Account
	syncs    map[string]syncItem
	alerts   map[string]StoredAlert
	packs    map[string]struct {
		v int64
		m []byte
	}
	chunks map[string][]byte
	claims map[string]claim
}

type claim struct {
	pub     []byte
	expires time.Time
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory {
	return &Memory{
		relay:    map[string][]relayItem{},
		accounts: map[string]Account{},
		syncs:    map[string]syncItem{},
		alerts:   map[string]StoredAlert{},
		packs: map[string]struct {
			v int64
			m []byte
		}{},
		chunks: map[string][]byte{},
		claims: map[string]claim{},
	}
}

// ClaimTag implements Store.
func (m *Memory) ClaimTag(_ context.Context, tag, pub []byte, expires, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := string(tag)
	if c, ok := m.claims[k]; ok && c.expires.After(now) && string(c.pub) != string(pub) {
		return ErrConflict
	}
	m.claims[k] = claim{append([]byte(nil), pub...), expires}
	return nil
}

// TagClaim implements Store.
func (m *Memory) TagClaim(_ context.Context, tag []byte, now time.Time) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.claims[string(tag)]
	if !ok || !c.expires.After(now) {
		return nil, ErrNotFound
	}
	return c.pub, nil
}

// RelayPut implements Store.
func (m *Memory) RelayPut(_ context.Context, tag, frame []byte, expires time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := string(tag)
	sum := sha256.Sum256(frame)
	for _, it := range m.relay[k] {
		if it.sum == sum {
			return nil
		}
	}
	if len(m.relay[k]) >= MaxBlobsPerTag {
		return ErrFull
	}
	m.relay[k] = append(m.relay[k], relayItem{append([]byte(nil), frame...), sum, RoundExpiry(expires)})
	return nil
}

// RelayTake implements Store.
func (m *Memory) RelayTake(_ context.Context, tag []byte, max int) ([][]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := string(tag)
	items := m.relay[k]
	n := min(max, len(items))
	out := make([][]byte, 0, n)
	for _, it := range items[:n] {
		out = append(out, it.frame)
	}
	m.relay[k] = items[n:]
	if len(m.relay[k]) == 0 {
		delete(m.relay, k)
	}
	return out, nil
}

// RelayPurge implements Store.
func (m *Memory) RelayPurge(_ context.Context, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for k, c := range m.claims {
		if !c.expires.After(now) {
			delete(m.claims, k)
		}
	}
	for k, items := range m.relay {
		keep := items[:0]
		for _, it := range items {
			if it.expires.After(now) {
				keep = append(keep, it)
			} else {
				n++
			}
		}
		if len(keep) == 0 {
			delete(m.relay, k)
		} else {
			m.relay[k] = keep
		}
	}
	return n, nil
}

// CreateAccount implements Store.
func (m *Memory) CreateAccount(_ context.Context, a Account) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.accounts[a.ID]; ok {
		return ErrConflict
	}
	if a.ParentID != "" {
		if _, ok := m.accounts[a.ParentID]; !ok {
			return ErrNotFound
		}
	}
	a.CreatedDay = a.CreatedDay.UTC().Truncate(24 * time.Hour)
	m.accounts[a.ID] = a
	return nil
}

// GetAccount implements Store.
func (m *Memory) GetAccount(_ context.Context, id string) (Account, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.accounts[id]
	if !ok {
		return Account{}, ErrNotFound
	}
	return a, nil
}

// Children implements Store.
func (m *Memory) Children(_ context.Context, parentID string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for id, a := range m.accounts {
		if a.ParentID == parentID {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out, nil
}

// SyncPut implements Store (compare-and-swap on the version).
func (m *Memory) SyncPut(_ context.Context, accountID, name string, expect int64, blob []byte) (int64, error) {
	if len(blob) > MaxSyncBlob {
		return 0, ErrFull
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := accountID + "/" + name
	cur := m.syncs[k]
	if cur.version != expect {
		return cur.version, ErrConflict
	}
	m.syncs[k] = syncItem{append([]byte(nil), blob...), cur.version + 1}
	return cur.version + 1, nil
}

// SyncGet implements Store.
func (m *Memory) SyncGet(_ context.Context, accountID, name string) ([]byte, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	it, ok := m.syncs[accountID+"/"+name]
	if !ok {
		return nil, 0, ErrNotFound
	}
	return it.blob, it.version, nil
}

// SaveAlert implements Store; returns false if already stored.
func (m *Memory) SaveAlert(_ context.Context, a StoredAlert) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := a.Country + "|" + a.SourceKey
	if _, ok := m.alerts[k]; ok {
		return false, nil
	}
	m.alerts[k] = a
	return true, nil
}

// ActiveAlerts implements Store.
func (m *Memory) ActiveAlerts(_ context.Context, country string, now time.Time) ([]StoredAlert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []StoredAlert
	for _, a := range m.alerts {
		if a.Country == country && a.Expires.After(now) {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SourceKey < out[j].SourceKey })
	return out, nil
}

// PurgeAlerts implements Store.
func (m *Memory) PurgeAlerts(_ context.Context, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for k, a := range m.alerts {
		if !a.Expires.After(now) {
			delete(m.alerts, k)
			n++
		}
	}
	return n, nil
}

// PutPack implements Store (monotonic version).
func (m *Memory) PutPack(_ context.Context, country string, version int64, manifest []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cur, ok := m.packs[country]; ok && cur.v >= version {
		return ErrConflict
	}
	m.packs[country] = struct {
		v int64
		m []byte
	}{version, append([]byte(nil), manifest...)}
	return nil
}

// LatestPack implements Store.
func (m *Memory) LatestPack(_ context.Context, country string) (int64, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.packs[country]
	if !ok {
		return 0, nil, ErrNotFound
	}
	return p.v, p.m, nil
}

// PutChunk implements Store.
func (m *Memory) PutChunk(_ context.Context, hash string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.chunks[hash] = append([]byte(nil), data...)
	return nil
}

// GetChunk implements Store.
func (m *Memory) GetChunk(_ context.Context, hash string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.chunks[hash]
	if !ok {
		return nil, ErrNotFound
	}
	return d, nil
}
