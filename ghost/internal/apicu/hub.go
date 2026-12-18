// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apicu

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Hub is the SaaS side: it serves each agent its signed policy and
// receives its events (docs/ghost/APICU.md). Agents are known by the
// SHA-256 of their token only.
type Hub struct {
	Dir string // policies/<agent>.signed.json, events/<agent>.jsonl, agents.json
	mu  sync.Mutex
}

var agentRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// NewAgentToken registers an agent and returns its token (shown once).
func (h *Hub) NewAgentToken(id string) (string, error) {
	if !agentRe.MatchString(id) {
		return "", errors.New("apicu: agent id: lowercase letters, digits and hyphens")
	}
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	tok := base64.RawURLEncoding.EncodeToString(b[:])
	sum := sha256.Sum256([]byte(tok))
	h.mu.Lock()
	defer h.mu.Unlock()
	m, _ := h.agents()
	m[id] = hex.EncodeToString(sum[:])
	raw, _ := json.MarshalIndent(m, "", "  ")
	if err := os.MkdirAll(h.Dir, 0o700); err != nil {
		return "", err
	}
	tmp := filepath.Join(h.Dir, ".agents.tmp")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return "", err
	}
	return tok, os.Rename(tmp, filepath.Join(h.Dir, "agents.json"))
}

func (h *Hub) agents() (map[string]string, error) {
	m := map[string]string{}
	raw, err := os.ReadFile(filepath.Join(h.Dir, "agents.json"))
	if err != nil {
		return m, err
	}
	return m, json.Unmarshal(raw, &m)
}

func (h *Hub) auth(r *http.Request, id string) bool {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !agentRe.MatchString(id) {
		return false
	}
	h.mu.Lock()
	m, _ := h.agents()
	h.mu.Unlock()
	want, err := hex.DecodeString(m[id])
	got := sha256.Sum256([]byte(tok))
	return err == nil && len(want) == 32 && subtle.ConstantTimeCompare(want, got[:]) == 1
}

func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 5 || parts[0] != "v1" || parts[1] != "apicu" || parts[2] != "agents" {
		http.NotFound(w, r)
		return
	}
	id := parts[3]
	if !h.auth(r, id) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// Last contact of an authenticated agent, for its "online" state.
	if err := os.MkdirAll(filepath.Join(h.Dir, "seen"), 0o700); err == nil {
		_ = os.WriteFile(filepath.Join(h.Dir, "seen", id), []byte(time.Now().UTC().Format(time.RFC3339)), 0o600) // #nosec G703 -- id authenticated above
	}
	switch {
	case parts[4] == "policy" && r.Method == http.MethodGet:
		h.policy(w, r, id)
	case parts[4] == "events" && r.Method == http.MethodPost:
		h.events(w, r, id)
	default:
		http.NotFound(w, r)
	}
}

func (h *Hub) policy(w http.ResponseWriter, r *http.Request, id string) {
	raw, err := os.ReadFile(filepath.Join(h.Dir, "policies", id+".signed.json")) // #nosec G304 G703 -- agent id checked against ^[a-z0-9-]+$ and authenticated before use
	if err != nil {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	var env Envelope
	if json.Unmarshal(raw, &env) != nil {
		http.Error(w, "damaged policy", http.StatusInternalServerError)
		return
	}
	body, _ := base64.StdEncoding.DecodeString(env.Policy)
	var p struct {
		Version int64 `json:"version"`
	}
	_ = json.Unmarshal(body, &p)
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	if p.Version <= after {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw) // #nosec G705 -- the agent's own signed policy, served as JSON (Content-Type application/json)
}

func (h *Hub) events(w http.ResponseWriter, r *http.Request, id string) {
	sc := bufio.NewScanner(io.LimitReader(r.Body, 16<<20))
	sc.Buffer(make([]byte, 0, 64<<10), 64<<10)
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	n := 0
	for sc.Scan() {
		var e Event
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue // an agent's line is data: a malformed one is skipped, not trusted
		}
		e.Reason = strings.ToValidUTF8(e.Reason, "")
		_ = enc.Encode(struct {
			Agent string `json:"agent"`
			Event
		}{id, e})
		n++
	}
	if err := os.MkdirAll(filepath.Join(h.Dir, "events"), 0o700); err != nil {
		http.Error(w, "storage", http.StatusInternalServerError)
		return
	}
	h.mu.Lock()
	f, err := os.OpenFile(filepath.Join(h.Dir, "events", id+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 G703 -- agent id checked against ^[a-z0-9-]+$ and authenticated before use
	if err == nil {
		_, err = f.Write(out.Bytes())
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	h.mu.Unlock()
	if err != nil {
		http.Error(w, "storage", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusAccepted)
	_, _ = io.WriteString(w, strconv.Itoa(n))
}
