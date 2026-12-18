// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package sso

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// OIDCConfig configures an OpenID Connect provider (Entra ID, Google,
// Keycloak…). The client secret comes from the vault, never from Git.
type OIDCConfig struct {
	Name         string
	Issuer       string // e.g. https://login.microsoftonline.com/<tenant>/v2.0
	ClientID     string
	ClientSecret string
	RedirectURL  string // https://<console>/api/sso/callback
	Scopes       []string
	GroupsClaim  string // default "groups"
	// StrongAMR and StrongACR are the values that attest a phishing-resistant
	// factor (RFC 8176 "hwk", "swk"; a provider's FIDO2 ACR).
	StrongAMR []string
	StrongACR []string
	Client    *http.Client // optional (pinned CA, egress)
}

// OIDC is an OpenID Connect provider.
type OIDC struct {
	cfg      OIDCConfig
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	ctx      context.Context
}

// NewOIDC reads the provider's discovery document and keys.
func NewOIDC(ctx context.Context, c OIDCConfig) (*OIDC, error) {
	if !strings.HasPrefix(c.Issuer, "https://") || c.ClientID == "" || !strings.HasPrefix(c.RedirectURL, "https://") {
		return nil, errors.New("sso: OIDC needs an https issuer, a client ID and an https redirect URL")
	}
	if c.GroupsClaim == "" {
		c.GroupsClaim = "groups"
	}
	if len(c.StrongAMR) == 0 {
		c.StrongAMR = []string{"hwk", "swk", "fido"}
	}
	if c.Client != nil {
		ctx = oidc.ClientContext(ctx, c.Client)
	}
	p, err := oidc.NewProvider(ctx, c.Issuer)
	if err != nil {
		return nil, fmt.Errorf("sso: OIDC discovery: %w", err)
	}
	scopes := append([]string{oidc.ScopeOpenID, "profile", "email"}, c.Scopes...)
	o := &OIDC{cfg: c, ctx: ctx,
		oauth:    oauth2.Config{ClientID: c.ClientID, ClientSecret: c.ClientSecret, Endpoint: p.Endpoint(), RedirectURL: c.RedirectURL, Scopes: scopes},
		verifier: p.Verifier(&oidc.Config{ClientID: c.ClientID, SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256, oidc.PS256, oidc.EdDSA}})}
	return o, nil
}

func (o *OIDC) Name() string { return o.cfg.Name }

// NewState makes the state, nonce and PKCE verifier of one login.
func NewState() State {
	return State{State: oauth2.GenerateVerifier(), Nonce: oauth2.GenerateVerifier(), Verifier: oauth2.GenerateVerifier()}
}

// Begin returns the authorization URL (code flow with PKCE S256).
func (o *OIDC) Begin(st *State) (string, error) {
	if st.State == "" || st.Nonce == "" || st.Verifier == "" {
		return "", errors.New("sso: state, nonce and verifier required")
	}
	return o.oauth.AuthCodeURL(st.State, oidc.Nonce(st.Nonce), oauth2.S256ChallengeOption(st.Verifier)), nil
}

// Finish exchanges the code and verifies the ID token.
func (o *OIDC) Finish(ctx context.Context, answer map[string]string, st State) (Identity, error) {
	if e := answer["error"]; e != "" {
		return Identity{}, fmt.Errorf("sso: provider refused: %s", e)
	}
	if answer["state"] == "" || answer["state"] != st.State {
		return Identity{}, errors.New("sso: state mismatch")
	}
	if o.cfg.Client != nil {
		ctx = context.WithValue(ctx, oauth2.HTTPClient, o.cfg.Client)
	}
	tok, err := o.oauth.Exchange(ctx, answer["code"], oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return Identity{}, fmt.Errorf("sso: code exchange: %w", err)
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok {
		return Identity{}, errors.New("sso: no ID token")
	}
	idt, err := o.verifier.Verify(oidc.ClientContext(ctx, o.cfg.Client), raw)
	if err != nil {
		return Identity{}, fmt.Errorf("sso: ID token refused: %w", err)
	}
	if idt.Nonce != st.Nonce {
		return Identity{}, errors.New("sso: nonce mismatch (replayed token)")
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		return Identity{}, err
	}
	id := Identity{Subject: idt.Subject, Name: str(claims["preferred_username"]), Email: str(claims["email"]), Groups: strs(claims[o.cfg.GroupsClaim])}
	if id.Name == "" {
		id.Name = str(claims["name"])
	}
	for _, a := range strs(claims["amr"]) {
		id.StrongFactor = id.StrongFactor || contains(o.cfg.StrongAMR, a)
	}
	id.StrongFactor = id.StrongFactor || contains(o.cfg.StrongACR, str(claims["acr"]))
	return id, nil
}

func str(v any) string { s, _ := v.(string); return s }

func strs(v any) []string {
	var out []string
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
	case string:
		out = []string{x}
	}
	return out
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if s != "" && strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}
