// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package api

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/store"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/wire"
)

// ClaimTTL is how long a tag claim lasts (clients re-claim upcoming tags).
const ClaimTTL = 48 * time.Hour

// ClaimRequest binds a relay tag to a per-tag public key that only the
// recipient can derive (from a secret never shared with contacts). Without
// it, anybody who knows a tag — i.e. any contact — could empty the mailbox.
type ClaimRequest struct {
	PublicKey string `json:"public_key"`
	TS        int64  `json:"ts"`
	Sig       string `json:"sig"`
}

// ClaimMessage is what the claim key signs.
func ClaimMessage(tag string, ts int64) []byte {
	return []byte("claim\n" + tag + "\n" + strconv.FormatInt(ts, 10))
}

// TakeMessage is what the claim key signs to retrieve frames.
func TakeMessage(tag string, ts int64, nonce string) []byte {
	return []byte("take\n" + tag + "\n" + strconv.FormatInt(ts, 10) + "\n" + nonce)
}

func (s *Server) relayClaim(w http.ResponseWriter, r *http.Request) {
	tag := r.PathValue("tag")
	if !reTag.MatchString(tag) {
		http.Error(w, "bad tag", http.StatusBadRequest)
		return
	}
	b, ok := readBody(w, r, 1024)
	if !ok {
		return
	}
	var req ClaimRequest
	dec := json.NewDecoder(bytesReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	pub, err1 := hex.DecodeString(req.PublicKey)
	sig, err2 := hex.DecodeString(req.Sig)
	now := s.Now()
	if err1 != nil || err2 != nil || len(pub) != ed25519.PublicKeySize ||
		now.Sub(time.Unix(req.TS, 0)).Abs() > skew ||
		!wire.Verify(pub, wire.LabelRelayTake, ClaimMessage(tag, req.TS), sig) {
		http.Error(w, "proof of possession failed", http.StatusUnauthorized)
		return
	}
	t, _ := hex.DecodeString(tag)
	switch err := s.Store.ClaimTag(r.Context(), t, pub, now.Add(ClaimTTL), now); {
	case errors.Is(err, store.ErrConflict):
		http.Error(w, "tag already claimed", http.StatusConflict)
	case err != nil:
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// takeAuthorized checks the signed take request against the tag claim.
// Unclaimed tags cannot be emptied (fail closed).
func (s *Server) takeAuthorized(r *http.Request, tag string, t []byte) bool {
	pub, err := s.Store.TagClaim(r.Context(), t, s.Now())
	if err != nil {
		return false
	}
	ts, err := strconv.ParseInt(r.Header.Get("X-Sentinel-TS"), 10, 64)
	nonce := r.Header.Get("X-Sentinel-Nonce")
	sig, err2 := hex.DecodeString(r.Header.Get("X-Sentinel-Sig"))
	if err != nil || err2 != nil || len(nonce) < 16 || len(nonce) > 64 ||
		s.Now().Sub(time.Unix(ts, 0)).Abs() > skew ||
		!wire.Verify(pub, wire.LabelRelayTake, TakeMessage(tag, ts, nonce), sig) {
		return false
	}
	return s.nonces.fresh("take|"+tag+"|"+nonce, s.Now())
}
