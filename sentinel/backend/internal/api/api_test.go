// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package api_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/api"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/eye"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/store"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/wire"
)

var now = time.Unix(1_800_000_000, 0)

func server() (*api.Server, http.Handler) {
	s := &api.Server{Store: store.NewMemory(), Now: func() time.Time { return now }}
	return s, s.Handler()
}

func do(h http.Handler, method, path string, body []byte, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func frame(size int, exp time.Time) []byte {
	f := make([]byte, size)
	copy(f, "SMB1")
	binary.BigEndian.PutUint64(f[21:29], uint64(exp.Unix()))
	f[100] = 0x42
	return f
}

func TestRelay(t *testing.T) {
	_, h := server()
	tag := "00112233445566778899aabbccddeeff"
	if w := do(h, "PUT", "/v1/relay/"+tag, frame(512, now.Add(time.Hour)), nil); w.Code != http.StatusAccepted {
		t.Fatalf("put %d", w.Code)
	}
	for name, b := range map[string][]byte{
		"size":    make([]byte, 700),
		"magic":   append([]byte("XXXX"), make([]byte, 508)...),
		"expired": frame(512, now.Add(-time.Second)),
	} {
		if w := do(h, "PUT", "/v1/relay/"+tag, b, nil); w.Code != http.StatusBadRequest {
			t.Errorf("%s accepted: %d", name, w.Code)
		}
	}
	if w := do(h, "PUT", "/v1/relay/NOTHEX", frame(512, now.Add(time.Hour)), nil); w.Code != http.StatusBadRequest {
		t.Error("bad tag accepted")
	}
	// Unclaimed tag: nobody can empty it.
	if w := do(h, "POST", "/v1/relay/"+tag+"/take", nil, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("unclaimed take %d", w.Code)
	}
	owner := claim(t, h, tag, http.StatusNoContent)
	claim(t, h, tag, http.StatusConflict) // a contact who knows the tag cannot claim it
	// Signature by another key is refused.
	_, intruder, _ := ed25519.GenerateKey(nil)
	if w := do(h, "POST", "/v1/relay/"+tag+"/take", nil, takeHeaders(intruder, tag, "nonce-intruder-01")); w.Code != http.StatusUnauthorized {
		t.Fatalf("intruder take %d", w.Code)
	}
	hdr := takeHeaders(owner, tag, "nonce-owner-00001")
	w := do(h, "POST", "/v1/relay/"+tag+"/take", nil, hdr)
	b := w.Body.Bytes()
	if len(b) != 4+512 || binary.BigEndian.Uint32(b[:4]) != 512 {
		t.Fatalf("take %d", len(b))
	}
	if w := do(h, "POST", "/v1/relay/"+tag+"/take", nil, hdr); w.Code != http.StatusUnauthorized {
		t.Fatal("replayed take accepted")
	}
	if w := do(h, "POST", "/v1/relay/"+tag+"/take", nil, takeHeaders(owner, tag, "nonce-owner-00002")); w.Body.Len() != 0 {
		t.Fatal("frame delivered twice")
	}
}

func claim(t *testing.T, h http.Handler, tag string, want int) ed25519.PrivateKey {
	pub, key, _ := ed25519.GenerateKey(nil)
	sig, _ := wire.Sign(key, wire.LabelRelayTake, api.ClaimMessage(tag, now.Unix()))
	b, _ := json.Marshal(api.ClaimRequest{PublicKey: hex.EncodeToString(pub), TS: now.Unix(), Sig: hex.EncodeToString(sig)})
	if w := do(h, "POST", "/v1/relay/"+tag+"/claim", b, nil); w.Code != want {
		t.Fatalf("claim %d, want %d", w.Code, want)
	}
	return key
}

func takeHeaders(key ed25519.PrivateKey, tag, nonce string) map[string]string {
	sig, _ := wire.Sign(key, wire.LabelRelayTake, api.TakeMessage(tag, now.Unix(), nonce))
	return map[string]string{"X-Sentinel-TS": strconv.FormatInt(now.Unix(), 10), "X-Sentinel-Nonce": nonce, "X-Sentinel-Sig": hex.EncodeToString(sig)}
}

type user struct {
	id  string
	pub ed25519.PublicKey
	key ed25519.PrivateKey
}

func register(t *testing.T, h http.Handler, kind string, parent *user) (user, int) {
	pub, key, _ := ed25519.GenerateKey(nil)
	ph := hex.EncodeToString(pub)
	sig, _ := wire.Sign(key, wire.LabelAccountAuth, api.RegisterMessage(ph, now.Unix()))
	req := api.RegisterRequest{PublicKey: ph, Kind: kind, TS: now.Unix(), Sig: hex.EncodeToString(sig)}
	if parent != nil {
		ps, _ := wire.Sign(parent.key, wire.LabelParentApproval, api.ParentApproval(pub, now.Unix()))
		req.ParentID, req.ParentSig = parent.id, hex.EncodeToString(ps)
	}
	b, _ := json.Marshal(req)
	w := do(h, "POST", "/v1/accounts", b, nil)
	return user{api.AccountID(pub), pub, key}, w.Code
}

func TestAccounts(t *testing.T) {
	_, h := server()
	parent, code := register(t, h, "adult", nil)
	if code != http.StatusCreated {
		t.Fatalf("adult %d", code)
	}
	if _, code := register(t, h, "minor", nil); code != http.StatusForbidden {
		t.Fatalf("minor without parent: %d", code)
	}
	if _, code := register(t, h, "minor", &parent); code != http.StatusCreated {
		t.Fatalf("minor with parent: %d", code)
	}
	// Proof of possession is required.
	pub, _, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	ph := hex.EncodeToString(pub)
	sig, _ := wire.Sign(other, wire.LabelAccountAuth, api.RegisterMessage(ph, now.Unix()))
	b, _ := json.Marshal(api.RegisterRequest{PublicKey: ph, Kind: "adult", TS: now.Unix(), Sig: hex.EncodeToString(sig)})
	if w := do(h, "POST", "/v1/accounts", b, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("stolen key registration: %d", w.Code)
	}
}

func TestSyncAuthReplayAndCAS(t *testing.T) {
	_, h := server()
	u, _ := register(t, h, "adult", nil)
	auth := func(method, path, nonce string, ts int64, body []byte) map[string]string {
		return map[string]string{"Authorization": api.AuthHeader(u.id, u.key, method, path, ts, nonce, body)}
	}
	body := []byte("e2e-ciphertext-v1")
	hdr := auth("PUT", "/v1/sync/plan", "nonce-0000000001", now.Unix(), body)
	hdr["X-Sentinel-Version"] = "0"
	if w := do(h, "PUT", "/v1/sync/plan", body, hdr); w.Code != http.StatusNoContent {
		t.Fatalf("put %d %s", w.Code, w.Body)
	}
	// Exact replay of the same signed request is refused.
	if w := do(h, "PUT", "/v1/sync/plan", body, hdr); w.Code != http.StatusUnauthorized {
		t.Fatalf("replay %d", w.Code)
	}
	// Stale timestamp.
	old := auth("GET", "/v1/sync/plan", "nonce-0000000002", now.Add(-time.Hour).Unix(), nil)
	if w := do(h, "GET", "/v1/sync/plan", nil, old); w.Code != http.StatusUnauthorized {
		t.Fatalf("stale %d", w.Code)
	}
	// Body swapped after signing.
	hdr2 := auth("PUT", "/v1/sync/plan", "nonce-0000000003", now.Unix(), body)
	hdr2["X-Sentinel-Version"] = "1"
	if w := do(h, "PUT", "/v1/sync/plan", []byte("other"), hdr2); w.Code != http.StatusUnauthorized {
		t.Fatalf("swapped body %d", w.Code)
	}
	// Stale version: conflict.
	hdr3 := auth("PUT", "/v1/sync/plan", "nonce-0000000004", now.Unix(), body)
	hdr3["X-Sentinel-Version"] = "0"
	if w := do(h, "PUT", "/v1/sync/plan", body, hdr3); w.Code != http.StatusConflict {
		t.Fatalf("cas %d", w.Code)
	}
	w := do(h, "GET", "/v1/sync/plan", nil, auth("GET", "/v1/sync/plan", "nonce-0000000005", now.Unix(), nil))
	if w.Code != 200 || w.Body.String() != "e2e-ciphertext-v1" || w.Header().Get("X-Sentinel-Version") != "1" {
		t.Fatalf("get %d %q", w.Code, w.Body)
	}
	if w := do(h, "GET", "/v1/sync/plan", nil, nil); w.Code != http.StatusUnauthorized {
		t.Fatal("anonymous read")
	}
}

func TestAlertsPacksChunks(t *testing.T) {
	s, h := server()
	ctx := context.Background()
	_, _ = s.Store.SaveAlert(ctx, store.StoredAlert{Country: "FR", SourceKey: "x/1", Envelope: []byte("SAL1..."), Expires: now.Add(time.Hour)})
	w := do(h, "GET", "/v1/alerts/FR", nil, nil)
	var out struct{ Alerts []string }
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if len(out.Alerts) != 1 {
		t.Fatalf("alerts %s", w.Body)
	}
	if w := do(h, "GET", "/v1/alerts/fr", nil, nil); w.Code != http.StatusBadRequest {
		t.Fatal("bad country accepted")
	}
	if w := do(h, "GET", "/v1/packs/FR", nil, nil); w.Code != http.StatusNotFound {
		t.Fatal("missing pack")
	}
	_ = s.Store.PutPack(ctx, "FR", 3, []byte("SPK1..."))
	if w := do(h, "GET", "/v1/packs/FR", nil, nil); w.Code != 200 || w.Header().Get("X-Sentinel-Pack-Version") != strconv.Itoa(3) {
		t.Fatal("pack")
	}
	hash := "ab" + string(bytes.Repeat([]byte("0"), 62))
	_ = s.Store.PutChunk(ctx, hash, []byte("chunk"))
	if w := do(h, "GET", "/v1/chunks/"+hash, nil, nil); w.Body.String() != "chunk" {
		t.Fatal("chunk")
	}
	if w := do(h, "GET", "/v1/chunks/zz", nil, nil); w.Code != http.StatusBadRequest {
		t.Fatal("bad hash")
	}
}

func TestGlobalRateLimit(t *testing.T) {
	s := &api.Server{Store: store.NewMemory(), Now: func() time.Time { return now }, Limits: api.Limits{Register: 1, Relay: 1, Sync: 1}}
	h := s.Handler()
	codes := map[int]int{}
	for i := 0; i < 10; i++ {
		codes[do(h, "PUT", "/v1/relay/00112233445566778899aabbccddeeff", frame(512, now.Add(time.Hour)), nil).Code]++
	}
	if codes[http.StatusTooManyRequests] == 0 {
		t.Fatalf("no throttling: %v", codes)
	}
}

func TestEye(t *testing.T) {
	s := &api.Server{Store: store.NewMemory(), Now: func() time.Time { return now }}
	if w := do(s.Handler(), "GET", "/v1/eye?lat=48.85&lon=2.35&radius_km=10", nil, nil); w.Code != http.StatusNotFound {
		t.Fatal("eye served while disabled")
	}
	s.Eye = &eye.Aggregator{Providers: []eye.Provider{&eye.Simulated{Lat: 48.85, Lon: 2.35}}}
	s.Eye.Refresh(context.Background(), now)
	h := s.Handler()
	w := do(h, "GET", "/v1/eye?lat=48.85&lon=2.35&radius_km=10", nil, nil)
	var out struct{ Events []eye.Rated }
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != 200 || len(out.Events) != 3 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, e := range out.Events {
		if e.Confidence <= 0 || e.Confidence > 1 || e.Freshness == "" {
			t.Fatalf("not rated: %+v", e)
		}
	}
	for _, c := range []struct{ view, want string }{{"", "simulated"}, {"off", "off"}, {"live", "live"}, {"bogus", "simulated"}} {
		s.EyeView = c.view
		var cfg struct{ Mode string }
		_ = json.Unmarshal(do(s.Handler(), "GET", "/v1/eye/config", nil, nil).Body.Bytes(), &cfg)
		if cfg.Mode != c.want {
			t.Fatalf("view %q: mode %q", c.view, cfg.Mode)
		}
	}
	// AUD-07: with a real source and no explicit mode, the view is live and
	// the sources are listed.
	s3 := &api.Server{Store: store.NewMemory(), Now: func() time.Time { return now },
		Eye: &eye.Aggregator{Providers: []eye.Provider{&eye.USGS{Client: http.DefaultClient, URL: "http://127.0.0.1:1/"}}}}
	var cfg3 struct {
		Mode    string
		Sources []eye.SourceStatus
	}
	_ = json.Unmarshal(do(s3.Handler(), "GET", "/v1/eye/config", nil, nil).Body.Bytes(), &cfg3)
	if cfg3.Mode != "live" || len(cfg3.Sources) != 1 || cfg3.Sources[0].Name != "usgs" {
		t.Fatalf("default with a real source: %+v", cfg3)
	}
	// "live" is never announced without the aggregator.
	s2 := &api.Server{Store: store.NewMemory(), Now: func() time.Time { return now }, EyeView: "live"}
	var cfg struct{ Mode string }
	_ = json.Unmarshal(do(s2.Handler(), "GET", "/v1/eye/config", nil, nil).Body.Bytes(), &cfg)
	if cfg.Mode != "simulated" {
		t.Fatalf("live without aggregator: %q", cfg.Mode)
	}
	if w := do(h, "GET", "/v1/eye?lat=x&lon=2&radius_km=10", nil, nil); w.Code != http.StatusBadRequest {
		t.Fatal("bad query accepted")
	}
}

// AUD-09: one account that floods the synchronization routes is throttled
// without starving the others.
func TestPerAccountRateLimit(t *testing.T) {
	s := &api.Server{Store: store.NewMemory(), Now: func() time.Time { return now },
		Limits: api.Limits{Register: 100, Relay: 100, Sync: 1000, PerAccount: 2}}
	h := s.Handler()
	greedy, _ := register(t, h, "adult", nil)
	calm, _ := register(t, h, "adult", nil)
	get := func(u user, i int) int {
		nonce := fmt.Sprintf("nonce-%010d-%s", i, u.id[:4])
		hdr := map[string]string{"Authorization": api.AuthHeader(u.id, u.key, "GET", "/v1/sync/plan", now.Unix(), nonce, nil)}
		return do(h, "GET", "/v1/sync/plan", nil, hdr).Code
	}
	throttled := 0
	for i := 0; i < 20; i++ {
		if get(greedy, i) == http.StatusTooManyRequests {
			throttled++
		}
	}
	if throttled == 0 {
		t.Fatal("a flooding account is not throttled")
	}
	if c := get(calm, 1000); c == http.StatusTooManyRequests {
		t.Fatalf("another account is starved: %d", c)
	}
}

func TestModelDownload(t *testing.T) {
	dir := t.TempDir()
	body := []byte("model weights")
	sum := sha256.Sum256(body)
	h := hex.EncodeToString(sum[:])
	if err := os.WriteFile(filepath.Join(dir, h), body, 0o644); err != nil {
		t.Fatal(err)
	}
	s := &api.Server{Store: store.NewMemory(), Now: func() time.Time { return now }, ModelsDir: dir}
	hd := s.Handler()
	if w := do(hd, "GET", "/v1/models/"+h, nil, nil); w.Code != 200 || w.Body.String() != "model weights" {
		t.Fatalf("%d %q", w.Code, w.Body)
	}
	if w := do(hd, "GET", "/v1/models/"+h, nil, map[string]string{"Range": "bytes=6-"}); w.Code != http.StatusPartialContent || w.Body.String() != "weights" {
		t.Fatalf("range: %d %q", w.Code, w.Body)
	}
	for _, bad := range []string{"../etc", strings.Repeat("0", 64)} {
		if w := do(hd, "GET", "/v1/models/"+bad, nil, nil); w.Code == http.StatusOK {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}
}
