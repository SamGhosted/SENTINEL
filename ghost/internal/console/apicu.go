// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/apicu"
	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
)

// Hub returns the Apicu hub of the workspace: the console is the SaaS the
// agents talk to.
func (w *Workspace) Hub() *apicu.Hub { return &apicu.Hub{Dir: w.path("apicu")} }

func (w *Workspace) apicuKey() (ed25519.PrivateKey, error) {
	k, _, err := app.LoadOrCreateKey(w.path("keys", "apicu.key"))
	return k, err
}

// ApicuPublicKey is installed on agents (trusted_keys) and listed as the
// layer-8 token issuer.
func (w *Workspace) ApicuPublicKey() (ed25519.PublicKey, error) {
	k, err := w.apicuKey()
	if err != nil {
		return nil, err
	}
	return k.Public().(ed25519.PublicKey), nil
}

// AgentInfo is one agent as the NOC sees it.
type AgentInfo struct {
	ID         string                       `json:"id"`
	Version    int64                        `json:"policy_version"`
	LastSeen   time.Time                    `json:"last_seen"`
	Online     bool                         `json:"online"`
	Layers     map[string]apicu.LayerConfig `json:"layers"`
	Events24h  int                          `json:"events_24h"`
	Blocked24h int                          `json:"blocked_24h"`
}

type storedEvent struct {
	Agent string `json:"agent"`
	apicu.Event
}

// ApicuEvents returns the recent events of every agent, newest first.
func (w *Workspace) ApicuEvents(max int) []storedEvent {
	files, _ := filepath.Glob(w.path("apicu", "events", "*.jsonl"))
	var out []storedEvent
	for _, f := range files {
		for _, l := range tailLines(f, max) {
			var e storedEvent
			if json.Unmarshal([]byte(l), &e) == nil {
				out = append(out, e)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// PolicySource returns the editable policy of an agent (unsigned JSON).
func (w *Workspace) PolicySource(agent string) (apicu.Policy, error) {
	raw, err := os.ReadFile(w.path("apicu", "sources", fileName(agent)+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return apicu.DefaultPolicy(agent, true), nil
	}
	if err != nil {
		return apicu.Policy{}, err
	}
	var p apicu.Policy
	return p, json.Unmarshal(raw, &p)
}

// PublishPolicy compiles, signs and publishes a new version of an agent's
// policy. Refused if it does not compile (agents would refuse it too).
func (w *Workspace) PublishPolicy(p apicu.Policy) (int64, error) {
	key, err := w.apicuKey()
	if err != nil {
		return 0, err
	}
	pub := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	if len(p.Identity.Protected) > 0 {
		has := false
		for _, i := range p.Identity.Issuers {
			has = has || i == pub
		}
		if !has {
			p.Identity.Issuers = append(p.Identity.Issuers, pub)
		}
	}
	prev, _ := w.PolicySource(p.Agent)
	if p.Version <= prev.Version {
		p.Version = prev.Version + 1
	}
	p.Format = apicu.PolicyFormat
	p.IssuedAt = time.Now().UTC()
	if p.ExpiresAt.IsZero() || p.ExpiresAt.Before(p.IssuedAt) {
		p.ExpiresAt = p.IssuedAt.Add(30 * 24 * time.Hour)
	}
	if _, err := apicu.Build(p, apicu.NewBans(1)); err != nil {
		return 0, err
	}
	signed, err := apicu.SignPolicy(p, key)
	if err != nil {
		return 0, err
	}
	for _, d := range []string{"sources", "policies"} {
		if err := os.MkdirAll(w.path("apicu", d), 0o700); err != nil {
			return 0, err
		}
	}
	src, _ := json.MarshalIndent(p, "", "  ")
	if err := writeAtomic(w.path("apicu", "sources", fileName(p.Agent)+".json"), src); err != nil {
		return 0, err
	}
	return p.Version, writeAtomic(w.path("apicu", "policies", p.Agent+".signed.json"), signed)
}

// Agents lists the registered agents with their state.
func (w *Workspace) Agents(now time.Time) []AgentInfo {
	raw, _ := os.ReadFile(w.path("apicu", "agents.json"))
	ids := map[string]string{}
	_ = json.Unmarshal(raw, &ids)
	evs := w.ApicuEvents(20000)
	var out []AgentInfo
	for id := range ids {
		a := AgentInfo{ID: id}
		if p, err := w.PolicySource(id); err == nil {
			a.Version, a.Layers = p.Version, p.Layers
		}
		for _, f := range []string{w.path("apicu", "events", id+".jsonl"), w.path("apicu", "seen", id)} {
			if st, err := os.Stat(f); err == nil && st.ModTime().UTC().After(a.LastSeen) {
				a.LastSeen = st.ModTime().UTC()
			}
		}
		a.Online = !a.LastSeen.IsZero() && now.Sub(a.LastSeen) < 5*time.Minute
		for _, e := range evs {
			if e.Agent == id && now.Sub(e.Time) < 24*time.Hour {
				a.Events24h++
				if e.Action == "blocked" {
					a.Blocked24h++
				}
			}
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// AccessToken issues a layer-8 token to a user who logged in with MFA.
func (w *Workspace) AccessToken(user, host string, paths []string, ttl time.Duration) (string, error) {
	if ttl <= 0 || ttl > 12*time.Hour {
		ttl = 8 * time.Hour
	}
	key, err := w.apicuKey()
	if err != nil {
		return "", err
	}
	now := time.Now()
	return apicu.SignToken(apicu.AccessToken{Subject: user, Host: strings.ToLower(host), Paths: paths,
		IssuedAt: now.Unix(), Expires: now.Add(ttl).Unix(), MFA: true}, key)
}

// LayerNames are the eight layers, in order.
var LayerNames = []string{"réseau", "protocole", "chiffrement", "waf", "api", "robots-abus", "sorties", "identité"}
