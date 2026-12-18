// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package api exposes the SENTINEL HTTP services: message relay, alerts,
// country packs, accounts and end-to-end encrypted sync.
//
// Privacy rules: no request logging of IP addresses or content, opaque
// payloads only, minimal metadata, bounded inputs everywhere.
package api

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/eye"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/store"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/wire"
)

// Mesh frame size classes accepted by the Internet relay (sentinel-mesh).
var frameSizes = map[int]bool{512: true, 2048: true, 8192: true, 32768: true}

// MaxRelayTTL caps how long the relay keeps a frame.
const MaxRelayTTL = 7 * 24 * time.Hour

var (
	reTag     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	reCountry = regexp.MustCompile(`^[A-Z]{2}$`)
	reHash    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reName    = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
)

// Server holds the dependencies.
type Server struct {
	Store  store.Store
	Now    func() time.Time
	Limits Limits          // zero value: DefaultLimits
	Eye    *eye.Aggregator // optional EYE aggregation
	// ModelsDir holds the on-device AI models a pack offers, each stored
	// under its SHA-256 (hex) as file name (SENTINEL_MODELS_DIR). Empty:
	// no model is served. The phone checks the digest against the signed
	// pack before any use.
	ModelsDir string
	// EyeView is the advanced (globe) view mode: "off", "simulated" or
	// "live" (SENTINEL_EYE_ADVANCED). Empty means "live" when a real source
	// is configured, else "simulated".
	EyeView string
	nonces  nonces
	// perAccount limits each authenticated account (set by Handler).
	perAccount *keyedBuckets
}

// Handler returns the HTTP routes.
func (s *Server) Handler() http.Handler {
	l := s.Limits
	if l == (Limits{}) {
		l = DefaultLimits
	}
	relay, reg, syn := newBucket(l.Relay), newBucket(l.Register), newBucket(l.Sync)
	s.perAccount = newKeyedBuckets(l.PerAccount, 100_000)
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /v1/relay/{tag}", s.limited(relay, s.relayPut))
	mux.HandleFunc("POST /v1/relay/{tag}/take", s.limited(relay, s.relayTake))
	mux.HandleFunc("POST /v1/relay/{tag}/claim", s.limited(relay, s.relayClaim))
	mux.HandleFunc("GET /v1/alerts/{country}", s.alerts)
	mux.HandleFunc("GET /v1/packs/{country}", s.pack)
	mux.HandleFunc("GET /v1/chunks/{hash}", s.chunk)
	mux.HandleFunc("GET /v1/models/{hash}", s.model)
	mux.HandleFunc("POST /v1/accounts", s.limited(reg, s.register))
	mux.HandleFunc("PUT /v1/sync/{name}", s.limited(syn, s.syncPut))
	mux.HandleFunc("GET /v1/sync/{name}", s.limited(syn, s.syncGet))
	mux.HandleFunc("GET /v1/eye", s.limited(syn, s.eyeNear))
	mux.HandleFunc("GET /v1/eye/config", s.limited(syn, s.eyeConfig))
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	return secure(mux)
}

func secure(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		h.ServeHTTP(w, r)
	})
}

func readBody(w http.ResponseWriter, r *http.Request, max int64) ([]byte, bool) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, max))
	if err != nil {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return nil, false
	}
	return b, true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// relayPut stores one sealed mesh frame for a pseudonymous tag. The relay
// cannot read it: it only checks the size class and magic, and reads the
// expiry from the frame header (capped).
func (s *Server) relayPut(w http.ResponseWriter, r *http.Request) {
	tag := r.PathValue("tag")
	if !reTag.MatchString(tag) {
		http.Error(w, "bad tag", http.StatusBadRequest)
		return
	}
	b, ok := readBody(w, r, 32768)
	if !ok {
		return
	}
	if !frameSizes[len(b)] || string(b[:4]) != "SMB1" {
		http.Error(w, "not a mesh frame", http.StatusBadRequest)
		return
	}
	now := s.Now()
	exp := time.Unix(int64(binary.BigEndian.Uint64(b[21:29])), 0)
	if !exp.After(now) {
		http.Error(w, "expired", http.StatusBadRequest)
		return
	}
	if exp.Sub(now) > MaxRelayTTL {
		exp = now.Add(MaxRelayTTL)
	}
	t, _ := hex.DecodeString(tag)
	switch err := s.Store.RelayPut(r.Context(), t, b, exp); {
	case errors.Is(err, store.ErrFull):
		http.Error(w, "mailbox full", http.StatusTooManyRequests)
	case err != nil:
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	default:
		// "Reçu par un relais" (never "Livré").
		w.WriteHeader(http.StatusAccepted)
	}
}

// relayTake returns and deletes up to 64 frames: u32 length || frame, ...
// Only the holder of the tag claim key may do so (see claim.go).
func (s *Server) relayTake(w http.ResponseWriter, r *http.Request) {
	tag := r.PathValue("tag")
	if !reTag.MatchString(tag) {
		http.Error(w, "bad tag", http.StatusBadRequest)
		return
	}
	t, _ := hex.DecodeString(tag)
	if !s.takeAuthorized(r, tag, t) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	frames, err := s.Store.RelayTake(r.Context(), t, 64)
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	for _, f := range frames {
		_ = binary.Write(w, binary.BigEndian, uint32(len(f)))
		_, _ = w.Write(f)
	}
}

func (s *Server) alerts(w http.ResponseWriter, r *http.Request) {
	cc := r.PathValue("country")
	if !reCountry.MatchString(cc) {
		http.Error(w, "bad country", http.StatusBadRequest)
		return
	}
	l, err := s.Store.ActiveAlerts(r.Context(), cc, s.Now())
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	out := make([]string, 0, len(l))
	for _, a := range l {
		out = append(out, base64.StdEncoding.EncodeToString(a.Envelope))
	}
	// Phones verify every envelope locally; the server is not trusted.
	writeJSON(w, map[string]any{"country": cc, "alerts": out})
}

func (s *Server) pack(w http.ResponseWriter, r *http.Request) {
	cc := r.PathValue("country")
	if !reCountry.MatchString(cc) {
		http.Error(w, "bad country", http.StatusBadRequest)
		return
	}
	v, m, err := s.Store.LatestPack(r.Context(), cc)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	} else if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("X-Sentinel-Pack-Version", strconv.FormatInt(v, 10))
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(m)
}

func (s *Server) chunk(w http.ResponseWriter, r *http.Request) {
	h := r.PathValue("hash")
	if !reHash.MatchString(h) {
		http.Error(w, "bad hash", http.StatusBadRequest)
		return
	}
	d, err := s.Store.GetChunk(r.Context(), h)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	} else if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	_, _ = w.Write(d)
}

// model serves an AI model file by content address. It is large: ranges
// are supported (resumed downloads); nothing identifies the phone.
func (s *Server) model(w http.ResponseWriter, r *http.Request) {
	h := r.PathValue("hash")
	if s.ModelsDir == "" || !reHash.MatchString(h) {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(filepath.Join(s.ModelsDir, h)) // h is 64 hex characters: no path
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	http.ServeContent(w, r, "", st.ModTime(), f)
}

// RegisterRequest creates an account. The key holder proves possession by
// signing "register\n<pubhex>\n<ts>". A minor account additionally needs
// the approval of an existing adult account (signature over child key || ts).
type RegisterRequest struct {
	PublicKey string `json:"public_key"`
	Kind      string `json:"kind"`
	TS        int64  `json:"ts"`
	Sig       string `json:"sig"`
	ParentID  string `json:"parent_id,omitempty"`
	ParentSig string `json:"parent_sig,omitempty"`
}

// RegisterMessage is what the new key signs.
func RegisterMessage(pubHex string, ts int64) []byte {
	return []byte("register\n" + pubHex + "\n" + strconv.FormatInt(ts, 10))
}

// ParentApproval is what the parent signs.
func ParentApproval(childPub []byte, ts int64) []byte {
	return binary.BigEndian.AppendUint64(append([]byte(nil), childPub...), uint64(ts))
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	b, ok := readBody(w, r, 4096)
	if !ok {
		return
	}
	var req RegisterRequest
	dec := json.NewDecoder(bytesReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	pub, err := hex.DecodeString(req.PublicKey)
	sig, err2 := hex.DecodeString(req.Sig)
	now := s.Now()
	if err != nil || err2 != nil || len(pub) != ed25519.PublicKeySize ||
		now.Sub(time.Unix(req.TS, 0)).Abs() > skew ||
		!wire.Verify(pub, wire.LabelAccountAuth, RegisterMessage(req.PublicKey, req.TS), sig) {
		http.Error(w, "proof of possession failed", http.StatusUnauthorized)
		return
	}
	acc := store.Account{ID: AccountID(pub), PublicKey: pub, CreatedDay: now}
	switch req.Kind {
	case "adult":
		acc.Kind = store.Adult
	case "minor":
		acc.Kind = store.Minor
		parent, err := s.Store.GetAccount(r.Context(), req.ParentID)
		psig, err2 := hex.DecodeString(req.ParentSig)
		if err != nil || err2 != nil || parent.Kind != store.Adult ||
			!wire.Verify(parent.PublicKey, wire.LabelParentApproval, ParentApproval(pub, req.TS), psig) {
			http.Error(w, "parent approval required", http.StatusForbidden)
			return
		}
		acc.ParentID = parent.ID
	default:
		http.Error(w, "bad kind", http.StatusBadRequest)
		return
	}
	switch err := s.Store.CreateAccount(r.Context(), acc); {
	case errors.Is(err, store.ErrConflict):
		http.Error(w, "exists", http.StatusConflict)
	case err != nil:
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	default:
		w.WriteHeader(http.StatusCreated)
		writeJSON(w, map[string]string{"id": acc.ID})
	}
}

// syncPut stores an end-to-end encrypted blob (opaque to the server) with
// optimistic concurrency: header X-Sentinel-Version is the expected version.
func (s *Server) syncPut(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !reName.MatchString(name) {
		http.Error(w, "bad name", http.StatusBadRequest)
		return
	}
	b, ok := readBody(w, r, store.MaxSyncBlob)
	if !ok {
		return
	}
	acc, err := s.authenticate(r, b)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !s.accountAllowed(w, acc.ID) {
		return
	}
	expect, err := strconv.ParseInt(r.Header.Get("X-Sentinel-Version"), 10, 64)
	if err != nil || expect < 0 {
		http.Error(w, "version header required", http.StatusBadRequest)
		return
	}
	v, err := s.Store.SyncPut(r.Context(), acc.ID, name, expect, b)
	w.Header().Set("X-Sentinel-Version", strconv.FormatInt(v, 10))
	switch {
	case errors.Is(err, store.ErrConflict):
		http.Error(w, "version conflict", http.StatusConflict)
	case err != nil:
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// accountAllowed applies the per-account limit (429 when exceeded).
func (s *Server) accountAllowed(w http.ResponseWriter, id string) bool {
	if s.perAccount == nil || s.perAccount.allow(id, s.Now()) {
		return true
	}
	w.Header().Set("Retry-After", "1")
	http.Error(w, "busy", http.StatusTooManyRequests)
	return false
}

func (s *Server) syncGet(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !reName.MatchString(name) {
		http.Error(w, "bad name", http.StatusBadRequest)
		return
	}
	acc, err := s.authenticate(r, nil)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !s.accountAllowed(w, acc.ID) {
		return
	}
	b, v, err := s.Store.SyncGet(r.Context(), acc.ID, name)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	} else if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("X-Sentinel-Version", strconv.FormatInt(v, 10))
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(b)
}

// eyeConfig tells the web globe view which mode to use. "live" is only
// reported when the aggregator runs; nothing secret is returned.
//
// With no explicit mode, the view is "live" as soon as a real source is
// configured: simulated data are shown only when there is nothing real to
// show (audit AUD-07). The state of every source is returned so that the
// user knows what feeds the view; it never holds a URL or a key.
func (s *Server) eyeConfig(w http.ResponseWriter, r *http.Request) {
	mode := s.EyeView
	switch {
	case mode == "off":
	case mode == "live" && s.Eye != nil:
	case mode == "" && s.Eye != nil && s.Eye.HasRealSource():
		mode = "live"
	default:
		mode = "simulated"
	}
	out := map[string]any{"mode": mode}
	if s.Eye != nil && mode != "off" {
		out["sources"] = s.Eye.Sources()
	}
	writeJSON(w, out)
}

// eyeNear serves aggregated public events around a point (EYE, §7.2).
// The coordinates of the query are not stored.
func (s *Server) eyeNear(w http.ResponseWriter, r *http.Request) {
	if s.Eye == nil {
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query()
	lat, e1 := strconv.ParseFloat(q.Get("lat"), 64)
	lon, e2 := strconv.ParseFloat(q.Get("lon"), 64)
	rad, e3 := strconv.ParseFloat(q.Get("radius_km"), 64)
	if e1 != nil || e2 != nil || e3 != nil {
		http.Error(w, "bad area", http.StatusBadRequest)
		return
	}
	evs, err := s.Eye.Near(lat, lon, rad)
	if err != nil {
		http.Error(w, "bad area", http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{
		"sources": s.Eye.Sources(),
		"events":  eye.Rate(evs, uint64(s.Now().Unix())),
		"notice":  "Événements publics, jamais des personnes. Les consignes officielles priment.",
	})
}
