// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apicu

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"net/netip"
	"strconv"
	"time"
)

// Policy formats.
const (
	PolicyFormat   = "ghost.apicu.policy.v1"
	EnvelopeFormat = "ghost.apicu.signed.v1"
)

// Policy is what the GHOST SaaS sends an agent.
type Policy struct {
	Format    string    `json:"format"`
	Agent     string    `json:"agent"`
	Version   int64     `json:"version"` // strictly increasing: an older policy is refused (no replay)
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"` // past it, the agent keeps enforcing and reports a stale policy

	Layers  map[string]LayerConfig `json:"layers"` // "1".."8"
	Network struct {
		Allow, Deny, Threats, Protected []string
		Rate, Burst                     float64
		// Unban lifts the current bans of these addresses or prefixes when
		// the policy is installed (lab correction C21); it carries no rule.
		Unban []string `json:",omitempty"`
	} `json:"network"`
	Protocol ProtocolConfig `json:"protocol"`
	TLS      TLSConfig      `json:"tls"`
	WAF      WAFConfig      `json:"waf"`
	API      APIConfig      `json:"api"`
	Abuse    AbuseConfig    `json:"abuse"`
	Egress   EgressConfig   `json:"egress"`
	Identity struct {
		Protected   []string `json:"protected"`
		Issuers     []string `json:"issuers"` // base64 Ed25519 public keys
		ClientCerts bool     `json:"client_certs"`
	} `json:"identity"`
	HostFirewall *HostFirewall `json:"host_firewall,omitempty"`
	// Gateway is the zone filter of an agent in gateway mode (E6).
	Gateway *Gateway `json:"gateway,omitempty"`
}

// Envelope is a signed policy.
type Envelope struct {
	Format    string `json:"format"`
	Policy    string `json:"policy"` // base64 of the exact policy bytes
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

// KeyID names a public key (first 16 hex of its SHA-256).
func KeyID(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return hex.EncodeToString(s[:8])
}

func signedBytes(policy []byte) []byte {
	return append([]byte(EnvelopeFormat+"\x00"), policy...)
}

// SignPolicy signs a policy (SaaS side; standard library Ed25519).
func SignPolicy(p Policy, key ed25519.PrivateKey) ([]byte, error) {
	if p.Format == "" {
		p.Format = PolicyFormat
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	pub := key.Public().(ed25519.PublicKey)
	env := Envelope{Format: EnvelopeFormat, Policy: base64.StdEncoding.EncodeToString(raw), KeyID: KeyID(pub),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, signedBytes(raw)))}
	return json.MarshalIndent(env, "", "  ")
}

// OpenPolicy verifies an envelope against the trusted SaaS keys and the
// agent's identity and last applied version.
func OpenPolicy(raw []byte, trusted []ed25519.PublicKey, agent string, lastVersion int64) (Policy, error) {
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil || env.Format != EnvelopeFormat {
		return Policy{}, errors.New("apicu: not a signed policy")
	}
	body, err1 := base64.StdEncoding.DecodeString(env.Policy)
	sig, err2 := base64.StdEncoding.DecodeString(env.Signature)
	if err1 != nil || err2 != nil {
		return Policy{}, errors.New("apicu: malformed signed policy")
	}
	ok := false
	for _, k := range trusted {
		if KeyID(k) == env.KeyID && pqsig.VerifyAny(k, "ghost.apicu.v1", signedBytes(body), sig) {
			ok = true
		}
	}
	if !ok {
		return Policy{}, errors.New("apicu: policy not signed by a trusted GHOST key")
	}
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("apicu: policy: %w", err)
	}
	switch {
	case p.Format != PolicyFormat:
		return Policy{}, errors.New("apicu: unknown policy format")
	case p.Agent != agent:
		return Policy{}, fmt.Errorf("apicu: policy for agent %q, not %q", p.Agent, agent)
	case p.Version <= lastVersion:
		return Policy{}, fmt.Errorf("apicu: policy version %d not newer than %d (replay refused)", p.Version, lastVersion)
	}
	return p, nil
}

func prefixes(ss []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range ss {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, err2 := netip.ParseAddr(s)
			if err2 != nil {
				return nil, fmt.Errorf("apicu: %q is not an address or range", s)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p)
	}
	return out, nil
}

// Built is a policy turned into running layers.
type Built struct {
	Layers []Layer
	Conf   map[int]LayerConfig
	Policy Policy
}

// Build compiles a policy. Any error refuses the whole policy (the agent
// keeps the previous one): a half-applied policy is never possible.
func Build(p Policy, bans *Bans) (Built, error) {
	if p.Gateway != nil {
		if err := p.Gateway.Check(); err != nil {
			return Built{}, err
		}
	}
	conf := map[int]LayerConfig{}
	for k, v := range p.Layers {
		n, err := strconv.Atoi(k)
		if err != nil || n < 1 || n > 8 {
			return Built{}, fmt.Errorf("apicu: unknown layer %q", k)
		}
		switch v.Mode {
		case Enforce, Learn, Off, "":
		default:
			return Built{}, fmt.Errorf("apicu: layer %d: mode %q", n, v.Mode)
		}
		if v.OnError != "" && v.OnError != "block" && v.OnError != "pass" {
			return Built{}, fmt.Errorf("apicu: layer %d: on_error %q", n, v.OnError)
		}
		conf[n] = v
	}
	nc := NetworkConfig{Rate: p.Network.Rate, Burst: p.Network.Burst}
	var err error
	for _, x := range []struct {
		dst *[]netip.Prefix
		src []string
	}{{&nc.Allow, p.Network.Allow}, {&nc.Deny, p.Network.Deny}, {&nc.Threats, p.Network.Threats}, {&nc.Protected, p.Network.Protected}} {
		if *x.dst, err = prefixes(x.src); err != nil {
			return Built{}, err
		}
	}
	if _, err := prefixes(p.Network.Unban); err != nil {
		return Built{}, err
	}
	w, err := NewWAF(p.WAF)
	if err != nil {
		return Built{}, err
	}
	ic := IdentityConfig{Protected: p.Identity.Protected, ClientCerts: p.Identity.ClientCerts}
	for _, s := range p.Identity.Issuers {
		k, err := base64.StdEncoding.DecodeString(s)
		if err != nil || !pqsig.ValidPublicKey(k) {
			return Built{}, errors.New("apicu: identity issuer is not an Ed25519 public key")
		}
		ic.Issuers = append(ic.Issuers, ed25519.PublicKey(k))
	}
	if len(ic.Protected) > 0 && len(ic.Issuers) == 0 && !ic.ClientCerts {
		return Built{}, errors.New("apicu: protected paths without any way to authenticate would lock everyone out")
	}
	if p.HostFirewall != nil {
		if err := p.HostFirewall.Check(); err != nil {
			return Built{}, err
		}
	}
	layers := []Layer{
		NewNetwork(nc, bans), NewProtocol(p.Protocol), &TLSLayer{C: p.TLS}, w,
		NewAPI(p.API), NewAbuse(p.Abuse, bans), &Egress{C: p.Egress}, &Identity{C: ic},
	}
	return Built{Layers: layers, Conf: conf, Policy: p}, nil
}

// DefaultPolicy protects from the first second, before the SaaS has sent
// anything: every layer on, WAF at paranoia 1, the usual abuse traps,
// response leak prevention. TLS is required only when the agent has a
// certificate.
func DefaultPolicy(agent string, tls bool) Policy {
	p := Policy{Format: PolicyFormat, Agent: agent, Version: 0, IssuedAt: time.Unix(0, 0).UTC()}
	p.Network.Rate, p.Network.Burst = 50, 200
	p.TLS.Require = tls
	p.WAF = WAFConfig{Paranoia: 1, AnomalyThreshold: 5}
	p.Egress = EgressConfig{ErrorLeaks: true, DirectoryListing: true}
	return p
}

// SignPolicyHybrid is SignPolicy with the SaaS hybrid key.
func SignPolicyHybrid(p Policy, k *pqsig.PrivateKey) ([]byte, error) {
	if p.Format == "" {
		p.Format = PolicyFormat
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	sig, err := k.Sign("ghost.apicu.v1", signedBytes(raw))
	if err != nil {
		return nil, err
	}
	env := Envelope{Format: EnvelopeFormat, Policy: base64.StdEncoding.EncodeToString(raw), KeyID: KeyID(k.Public().Bytes()),
		Signature: base64.StdEncoding.EncodeToString(sig)}
	return json.MarshalIndent(env, "", "  ")
}
