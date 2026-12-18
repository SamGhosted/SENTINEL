// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package api

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/store"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/wire"
)

// AccountID derives an account identifier from its public key.
func AccountID(pub []byte) string {
	s := sha256.Sum256(pub)
	return hex.EncodeToString(s[:16])
}

// RequestMessage is what a client signs to authenticate a request:
// method \n path \n timestamp \n nonce \n hex(sha256(body)).
func RequestMessage(method, path string, ts int64, nonce string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(method + "\n" + path + "\n" + strconv.FormatInt(ts, 10) + "\n" + nonce + "\n" + hex.EncodeToString(sum[:]))
}

// AuthHeader builds the Authorization header value (client side, tests).
func AuthHeader(id string, key ed25519.PrivateKey, method, path string, ts int64, nonce string, body []byte) string {
	sig, _ := wire.Sign(key, wire.LabelAccountAuth, RequestMessage(method, path, ts, nonce, body))
	return "Sentinel id=" + id + ",ts=" + strconv.FormatInt(ts, 10) + ",nonce=" + nonce + ",sig=" + hex.EncodeToString(sig)
}

// nonces is a bounded replay cache of (id, nonce) pairs within the window.
type nonces struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

const skew = 5 * time.Minute

func (n *nonces) fresh(key string, now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.seen == nil {
		n.seen = map[string]time.Time{}
	}
	if len(n.seen) > 100_000 {
		for k, t := range n.seen {
			if now.Sub(t) > 2*skew {
				delete(n.seen, k)
			}
		}
		if len(n.seen) > 100_000 {
			return false // fail closed under pressure
		}
	}
	if _, ok := n.seen[key]; ok {
		return false
	}
	n.seen[key] = now
	return true
}

var errAuth = errors.New("authentication failed")

// authenticate verifies a signed request and returns the account.
func (s *Server) authenticate(r *http.Request, body []byte) (store.Account, error) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Sentinel ") {
		return store.Account{}, errAuth
	}
	kv := map[string]string{}
	for _, part := range strings.Split(strings.TrimPrefix(h, "Sentinel "), ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			return store.Account{}, errAuth
		}
		kv[k] = v
	}
	ts, err := strconv.ParseInt(kv["ts"], 10, 64)
	if err != nil || len(kv["nonce"]) < 16 || len(kv["nonce"]) > 64 {
		return store.Account{}, errAuth
	}
	now := s.Now()
	if d := now.Sub(time.Unix(ts, 0)); d > skew || d < -skew {
		return store.Account{}, errAuth
	}
	acc, err := s.Store.GetAccount(r.Context(), kv["id"])
	if err != nil {
		return store.Account{}, errAuth
	}
	sig, err := hex.DecodeString(kv["sig"])
	if err != nil || !wire.Verify(acc.PublicKey, wire.LabelAccountAuth, RequestMessage(r.Method, r.URL.Path, ts, kv["nonce"], body), sig) {
		return store.Account{}, errAuth
	}
	if !s.nonces.fresh(acc.ID+"|"+kv["nonce"], now) {
		return store.Account{}, errAuth
	}
	return acc, nil
}
