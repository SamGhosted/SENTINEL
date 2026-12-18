// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package credbroker resolves an opaque credential handle to a host-scoped
// injector, server-side, so an engine can present a witness-account credential
// without ever receiving its value as data to log or store (design in
// docs/ghost/REFERENCE-IDENTIFIANT.md). The secret flows only through the
// set callback of Injector.Apply; it is never returned, logged, put in an
// error, or placed in any retained field.
//
// Posture: witness account against witness object (decision D62). The handle
// names a credential the operator provisioned into the instance vault for the
// test; the broker checks the request's single host is within that
// credential's declared scope and refuses otherwise (fail closed).
package credbroker

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/vault"
)

// Errors are deliberately value-free: none ever embeds the secret.
var (
	// ErrUnknownHandle: no credential with that handle in the vault.
	ErrUnknownHandle = errors.New("credbroker: unknown credential handle")
	// ErrOutOfScope: the request host is not within the credential's scope.
	ErrOutOfScope = errors.New("credbroker: host is not within the credential scope")
	// ErrNoCredential: the entry carries nothing presentable as HTTP auth.
	ErrNoCredential = errors.New("credbroker: entry has no usable credential")
)

// Descriptor is the non-secret description of a resolved credential, safe to
// write to the audit journal. It never carries the value.
type Descriptor struct {
	Handle string `json:"handle"`
	Host   string `json:"host"`
	Scheme string `json:"scheme"` // "bearer" or "basic"
}

// Injector applies one credential to an outgoing request. The engine calls
// Apply with a set function that writes a request header; the secret value is
// visible only inside that call and is never handed back to the engine as data.
type Injector interface {
	Apply(set func(name, value string))
	Describe() Descriptor
}

// Store is the subset of the vault the broker needs. *vault.Vault satisfies it.
type Store interface {
	Get(id string) (vault.Entry, error)
}

// Resolver turns a handle plus the request host into an injector.
type Resolver interface {
	Resolve(handle, host string) (Injector, error)
}

// VaultResolver resolves handles against a GHOST vault.
type VaultResolver struct{ store Store }

// NewVaultResolver builds a resolver over the given store.
func NewVaultResolver(s Store) *VaultResolver { return &VaultResolver{store: s} }

var _ Resolver = (*VaultResolver)(nil)

// Resolve looks up the handle, checks the host is within the credential's
// declared scope, and returns an injector. It fails closed on any gap and
// never reveals the value.
func (r *VaultResolver) Resolve(handle, host string) (Injector, error) {
	handle = strings.TrimSpace(handle)
	host = strings.TrimSpace(host)
	if handle == "" || host == "" {
		return nil, errors.New("credbroker: handle and host are required")
	}
	e, err := r.store.Get(handle)
	if err != nil {
		return nil, ErrUnknownHandle
	}
	if !hostInScope(e.Scope, host) {
		return nil, ErrOutOfScope
	}
	if e.Secret == nil {
		return nil, ErrNoCredential
	}
	switch {
	case e.Secret.Token != "":
		return &injector{desc: Descriptor{Handle: handle, Host: host, Scheme: "bearer"}, header: "Authorization", value: "Bearer " + e.Secret.Token}, nil
	case e.Secret.Username != "":
		basic := base64.StdEncoding.EncodeToString([]byte(e.Secret.Username + ":" + e.Secret.Password))
		return &injector{desc: Descriptor{Handle: handle, Host: host, Scheme: "basic"}, header: "Authorization", value: "Basic " + basic}, nil
	default:
		return nil, ErrNoCredential
	}
}

// injector holds the resolved header value in an unexported field, reachable
// only through Apply. It is never marshaled or logged.
type injector struct {
	desc   Descriptor
	header string
	value  string
}

func (i *injector) Apply(set func(name, value string)) {
	if set == nil {
		return
	}
	set(i.header, i.value)
}

func (i *injector) Describe() Descriptor { return i.desc }

// hostInScope reports whether host is covered by the credential's scope: an
// exact (case-insensitive) host match, or, when host is an IP, a CIDR in scope
// that contains it. Nothing else matches, so a credential is never presented to
// a host the operator did not declare.
func hostInScope(scope []string, host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	// A target may be a range: it is covered only if a scope prefix holds
	// all of it (a /32 or /128 is a single address).
	if tp, err := netip.ParsePrefix(h); err == nil {
		tp = tp.Masked()
		for _, s := range scope {
			if sp, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil && sp.Bits() <= tp.Bits() && sp.Contains(tp.Addr()) {
				return true
			}
		}
		if tp.IsSingleIP() {
			h = tp.Addr().String()
		} else {
			return false
		}
	}
	ip, ipErr := netip.ParseAddr(h)
	for _, s := range scope {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		if s == h {
			return true
		}
		if ipErr == nil {
			if pfx, err := netip.ParsePrefix(s); err == nil && pfx.Contains(ip) {
				return true
			}
		}
	}
	return false
}

// AuditData returns the descriptor as journal fields (no value), a convenience
// for callers that log the resolution with audit.Event.Data.
func AuditData(d Descriptor) map[string]string {
	return map[string]string{"cred_handle": d.Handle, "cred_host": d.Host, "cred_scheme": d.Scheme}
}
