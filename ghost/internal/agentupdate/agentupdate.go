// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package agentupdate updates GHOST agents (B7): signed releases, a
// rollout in waves starting with a canary, and an automatic rollback when
// an updated agent stops sending its heartbeat.
//
// Three parts:
//   - Release: a manifest signed post-quantum (pqsig, Ed25519 + ML-DSA-65)
//     naming the version, platform, size and SHA-256 of the program;
//   - Rollout: the console's plan, which moves to the next wave only when
//     every agent of the current one is healthy on the new version for a
//     soak period, and withdraws the release by itself when one is not;
//   - Apply, Confirm and Recover: the agent side, which keeps the previous
//     program and restores it when the new one does not confirm in time.
package agentupdate

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
)

// Format names a release manifest.
const Format = "ghost.agent-release.v1"

// Context is the signing context of release manifests.
const Context = "ghost.agentupdate.v1"

// Release describes one agent program.
type Release struct {
	Format    string    `json:"format"`
	Version   string    `json:"version"`
	Platform  string    `json:"platform"` // GOOS/GOARCH
	SHA256    string    `json:"sha256"`
	Size      int64     `json:"size"`
	Issued    time.Time `json:"issued"`
	KeyID     string    `json:"key_id"`
	Signature string    `json:"signature,omitempty"`
}

var (
	versionRE  = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$`)
	platformRE = regexp.MustCompile(`^(linux|windows|darwin)/(amd64|arm64)$`)
	sha256RE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func (r Release) message() []byte {
	r.Signature = ""
	b, _ := json.Marshal(r)
	return append([]byte("ghost/agent-release/v1\x00"), b...)
}

func (r Release) check() error {
	switch {
	case r.Format != Format:
		return errors.New("agentupdate: not an agent release")
	case !versionRE.MatchString(r.Version):
		return fmt.Errorf("agentupdate: version %q", r.Version)
	case !platformRE.MatchString(r.Platform):
		return fmt.Errorf("agentupdate: platform %q", r.Platform)
	case !sha256RE.MatchString(r.SHA256) || r.Size <= 0 || r.Size > 512<<20:
		return errors.New("agentupdate: digest or size")
	}
	return nil
}

// Sign builds and signs the release of program (hybrid key).
func Sign(program []byte, version, platform string, k *pqsig.PrivateKey, now time.Time) (Release, error) {
	sum := sha256.Sum256(program)
	r := Release{Format: Format, Version: version, Platform: platform, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(program)),
		Issued: now.UTC().Truncate(time.Second), KeyID: k.Public().KeyID()}
	if err := r.check(); err != nil {
		return Release{}, err
	}
	sig, err := k.Sign(Context, r.message())
	if err != nil {
		return Release{}, err
	}
	r.Signature = base64.StdEncoding.EncodeToString(sig)
	return r, nil
}

// ErrUntrusted refuses a release not signed by a trusted key.
var ErrUntrusted = errors.New("agentupdate: release not signed by a trusted key")

// Verify checks the manifest against the trusted keys (raw public keys,
// hybrid or Ed25519) and, when program is not nil, the program itself.
func Verify(raw []byte, trusted [][]byte, program []byte) (Release, error) {
	var r Release
	if err := json.Unmarshal(raw, &r); err != nil {
		return Release{}, fmt.Errorf("agentupdate: manifest: %w", err)
	}
	if err := r.check(); err != nil {
		return Release{}, err
	}
	sig, err := base64.StdEncoding.DecodeString(r.Signature)
	if err != nil {
		return Release{}, ErrUntrusted
	}
	ok := false
	for _, k := range trusted {
		if keyID(k) == r.KeyID && pqsig.VerifyAny(k, Context, r.message(), sig) {
			ok = true
			break
		}
	}
	if !ok {
		return Release{}, ErrUntrusted
	}
	if program != nil {
		sum := sha256.Sum256(program)
		if int64(len(program)) != r.Size || hex.EncodeToString(sum[:]) != r.SHA256 {
			return Release{}, errors.New("agentupdate: the program does not match its signed release")
		}
	}
	return r, nil
}

func keyID(raw []byte) string {
	if p, err := pqsig.NewPublicKey(raw); err == nil {
		return p.KeyID()
	}
	sum := sha256.Sum256(raw)
	return "ed25519:" + hex.EncodeToString(sum[:8])
}

// Wave is one stage of a rollout.
type Wave struct {
	Name   string   `json:"name"`
	Agents []string `json:"agents"`
}

// Waves splits agents into a canary (the first canary agents, at least
// one), then a quarter, then the rest. The order is stable (sorted ids),
// so a plan can be recomputed.
func Waves(agents []string, canary int) []Wave {
	a := append([]string(nil), agents...)
	sort.Strings(a)
	if len(a) == 0 {
		return nil
	}
	if canary < 1 {
		canary = 1
	}
	if canary > len(a) {
		canary = len(a)
	}
	out := []Wave{{Name: "canari", Agents: a[:canary]}}
	rest := a[canary:]
	q := (len(rest) + 3) / 4
	if q > 0 && q < len(rest) {
		out = append(out, Wave{Name: "25 %", Agents: rest[:q]})
		rest = rest[q:]
	}
	if len(rest) > 0 {
		out = append(out, Wave{Name: "reste", Agents: rest})
	}
	return out
}

// Report is what the console knows of one agent: its version and last
// heartbeat.
type Report struct {
	Version   string
	Heartbeat time.Time
}

// State of a rollout.
const (
	StateRunning   = "en cours"
	StateDone      = "terminé"
	StateWithdrawn = "retirée"
)

// Rollout is a release being deployed.
type Rollout struct {
	Release Release `json:"release"`
	Waves   []Wave  `json:"waves"`
	Current int     `json:"current"` // index of the wave being deployed
	// WaveStarted is when the current wave was offered the release.
	WaveStarted time.Time `json:"wave_started"`
	State       string    `json:"state"`
	Reason      string    `json:"reason,omitempty"`
	// Soak: how long a wave must stay healthy before the next one; Grace:
	// how long an agent has to come back on the new version.
	Soak  time.Duration `json:"soak"`
	Grace time.Duration `json:"grace"`
	// Heartbeat: an agent silent longer than this is unhealthy.
	Heartbeat time.Duration `json:"heartbeat"`
}

// NewRollout starts a rollout with defaults: 1 canary, soak 24 h, grace
// 30 min, heartbeat 5 min.
func NewRollout(r Release, agents []string, now time.Time) Rollout {
	return Rollout{Release: r, Waves: Waves(agents, 1), WaveStarted: now, State: StateRunning,
		Soak: 24 * time.Hour, Grace: 30 * time.Minute, Heartbeat: 5 * time.Minute}
}

// Offered reports whether agent may install the release now.
func (ro Rollout) Offered(agent string) bool {
	if ro.State != StateRunning {
		return false
	}
	for i := 0; i <= ro.Current && i < len(ro.Waves); i++ {
		for _, a := range ro.Waves[i].Agents {
			if a == agent {
				return true
			}
		}
	}
	return false
}

// Step advances the rollout from the agents' reports. It withdraws the
// release when an agent of the current wave is on the new version but
// silent, or still not on it after the grace period (the agent rolled
// back): a faulty version is withdrawn by itself, before the next wave.
func (ro Rollout) Step(reports map[string]Report, now time.Time) Rollout {
	if ro.State != StateRunning || ro.Current >= len(ro.Waves) {
		return ro
	}
	w := ro.Waves[ro.Current]
	healthySince := ro.WaveStarted
	for _, a := range w.Agents {
		rep := reports[a]
		silent := now.Sub(rep.Heartbeat) > ro.Heartbeat
		switch {
		case rep.Version == ro.Release.Version && silent && now.Sub(ro.WaveStarted) > ro.Grace:
			return ro.withdraw(fmt.Sprintf("l'agent %s ne donne plus de battement de cœur depuis la version %s (vague %s)", a, ro.Release.Version, w.Name))
		case rep.Version != ro.Release.Version && now.Sub(ro.WaveStarted) > ro.Grace:
			return ro.withdraw(fmt.Sprintf("l'agent %s n'est pas passé à la version %s après %s (retour arrière probable, vague %s)", a, ro.Release.Version, ro.Grace, w.Name))
		case rep.Version != ro.Release.Version || silent:
			return ro // still updating: wait
		}
	}
	if now.Sub(healthySince) < ro.Soak {
		return ro
	}
	ro.Current++
	ro.WaveStarted = now
	if ro.Current >= len(ro.Waves) {
		ro.State = StateDone
	}
	return ro
}

func (ro Rollout) withdraw(reason string) Rollout {
	ro.State, ro.Reason = StateWithdrawn, reason
	return ro
}
