// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apicu

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"net/http"
	"strings"
	"time"
)

// IdentityConfig is layer 8's policy: zero trust for sensitive paths.
type IdentityConfig struct {
	// Protected path prefixes (administration, back office, internal APIs).
	Protected []string `json:"protected"`
	// Issuers are the public keys allowed to sign access tokens (the GHOST
	// SaaS issues them after the user's multi-factor authentication).
	Issuers []ed25519.PublicKey `json:"-"`
	// ClientCerts accepts a verified TLS client certificate instead of a token
	// (the server's TLS settings verify it against the client CA).
	ClientCerts bool `json:"client_certs"`
}

// AccessToken is what the SaaS signs.
type AccessToken struct {
	Subject  string   `json:"sub"`
	Host     string   `json:"aud"`
	Paths    []string `json:"paths"` // prefixes allowed (subset of Protected)
	Expires  int64    `json:"exp"`
	IssuedAt int64    `json:"iat"`
	MFA      bool     `json:"mfa"`
}

// SignToken signs a token (used by the SaaS hub; standard library Ed25519).
func SignToken(t AccessToken, key ed25519.PrivateKey) (string, error) {
	p, err := json.Marshal(t)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	body := enc.EncodeToString(p)
	sig := ed25519.Sign(key, []byte("ghost.apicu.token.v1."+body))
	return body + "." + enc.EncodeToString(sig), nil
}

// VerifyToken checks a token's signature and validity.
func VerifyToken(s string, issuers []ed25519.PublicKey, host string, now time.Time) (AccessToken, error) {
	body, sig, ok := strings.Cut(strings.TrimSpace(s), ".")
	if !ok || len(s) > 4096 {
		return AccessToken{}, errors.New("malformed token")
	}
	enc := base64.RawURLEncoding
	raw, err1 := enc.DecodeString(body)
	sb, err2 := enc.DecodeString(sig)
	if err1 != nil || err2 != nil || len(sb) != ed25519.SignatureSize {
		return AccessToken{}, errors.New("malformed token")
	}
	valid := false
	for _, k := range issuers {
		if pqsig.VerifyAny(k, "ghost.apicu.v1", []byte("ghost.apicu.token.v1."+body), sb) {
			valid = true
		}
	}
	if !valid {
		return AccessToken{}, errors.New("signature not from a trusted issuer")
	}
	var t AccessToken
	if err := json.Unmarshal(raw, &t); err != nil {
		return AccessToken{}, errors.New("malformed token")
	}
	n := now.Unix()
	switch {
	case t.Subject == "":
		return t, errors.New("token without subject")
	case n > t.Expires+30:
		return t, errors.New("token expired")
	case t.IssuedAt > n+60:
		return t, errors.New("token issued in the future")
	case t.Expires-t.IssuedAt > 12*3600:
		return t, errors.New("token lifetime above 12 hours")
	case !strings.EqualFold(t.Host, host):
		return t, errors.New("token for another site")
	case !t.MFA:
		return t, errors.New("token issued without multi-factor authentication")
	}
	return t, nil
}

// Identity is layer 8.
type Identity struct {
	C   IdentityConfig
	Now func() time.Time
}

func (*Identity) Level() int   { return 8 }
func (*Identity) Name() string { return "identité" }

func hostOnly(h string) string {
	if i := strings.LastIndexByte(h, ':'); i > 0 && !strings.Contains(h[i:], "]") {
		return h[:i]
	}
	return h
}

func (id *Identity) Inspect(x *Exchange) Decision {
	path := x.Req.URL.Path
	prot := ""
	for _, p := range id.C.Protected {
		if strings.HasPrefix(path, p) {
			prot = p
			break
		}
	}
	if prot == "" {
		return Ok()
	}
	deny := func(why string) Decision {
		d := Deny("ID-REQUIRED", why)
		d.Status = http.StatusUnauthorized
		return d
	}
	if id.C.ClientCerts && x.Req.TLS != nil && len(x.Req.TLS.VerifiedChains) > 0 {
		x.Identity = "cert:" + x.Req.TLS.VerifiedChains[0][0].Subject.CommonName
		return Ok()
	}
	tok := ""
	if h := x.Req.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		tok = strings.TrimPrefix(h, "Bearer ")
	} else if c, err := x.Req.Cookie("ghost_access"); err == nil {
		tok = c.Value
	}
	if tok == "" {
		return deny("protected path " + prot + ": access token required")
	}
	now := time.Now()
	if id.Now != nil {
		now = id.Now()
	}
	t, err := VerifyToken(tok, id.C.Issuers, hostOnly(x.Req.Host), now)
	if err != nil {
		return deny(err.Error())
	}
	for _, p := range t.Paths {
		if strings.HasPrefix(path, p) {
			x.Identity = t.Subject
			return Ok()
		}
	}
	return deny("token does not grant " + prot)
}
