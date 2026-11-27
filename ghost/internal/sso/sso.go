// Package sso maps a directory identity to a GHOST role (evolution E18).
//
// The protocols themselves (OpenID Connect, SAML 2.0, WebAuthn) must come
// from audited libraries vendored in the module (E18: go-oidc, a SAML
// library, go-webauthn), never from an implementation of GHOST's own: they
// are not in vendor/ yet, and adding them needs the owner's approval. This
// package holds what does not depend on them: the mapping from directory
// groups to roles, checked, and the Provider contract they will fulfil.
package sso

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// Roles of the console, lowest to highest.
const (
	RoleReader  = "lecteur"
	RoleAnalyst = "analyste"
	RoleAdmin   = "admin"
)

var rank = map[string]int{RoleReader: 1, RoleAnalyst: 2, RoleAdmin: 3}

// Mapping binds a directory group (its name or identifier as the provider
// sends it, e.g. an Entra ID group object ID) to a role.
type Mapping struct {
	Group string `json:"group"`
	Role  string `json:"role"`
}

// Mappings is a checked list.
type Mappings []Mapping

// Check validates the mappings.
func (ms Mappings) Check() error {
	if len(ms) == 0 || len(ms) > 200 {
		return errors.New("sso: 1 to 200 group mappings")
	}
	seen := map[string]bool{}
	for _, m := range ms {
		g := strings.TrimSpace(m.Group)
		if g == "" || len(g) > 256 || strings.ContainsAny(g, "\r\n") || seen[g] {
			return fmt.Errorf("sso: invalid or repeated group %q", m.Group)
		}
		if rank[m.Role] == 0 {
			return fmt.Errorf("sso: role of %q must be lecteur, analyste or admin", m.Group)
		}
		seen[g] = true
	}
	return nil
}

// RoleFor returns the highest role the groups give, "" when none is mapped
// (no group, no access: a directory account is not a GHOST account by
// itself).
func (ms Mappings) RoleFor(groups []string) string {
	has := map[string]bool{}
	for _, g := range groups {
		has[strings.TrimSpace(g)] = true
	}
	best := ""
	for _, m := range ms {
		if has[m.Group] && rank[m.Role] > rank[best] {
			best = m.Role
		}
	}
	return best
}

// Identity is what a provider proves about a person.
type Identity struct {
	Subject string   // stable identifier at the provider
	Name    string   // display or login name
	Email   string
	Groups  []string
	// StrongFactor: the provider vouches for a phishing-resistant factor
	// (WebAuthn, FIDO2) in this authentication (OIDC "amr", SAML authn
	// context). Required for the instance administrators (E7, E18).
	StrongFactor bool
}

// Provider is a directory login (OIDC or SAML), implemented with an
// audited library.
type Provider interface {
	Name() string
	// Begin returns the address the browser is sent to.
	Begin(state, nonce string) (string, error)
	// Finish checks the provider's answer (signature, issuer, audience,
	// expiry, nonce) and returns the identity.
	Finish(ctx context.Context, answer map[string]string, nonce string) (Identity, error)
}

// ErrNoStrongFactor refuses an administrator without a phishing-resistant
// factor.
var ErrNoStrongFactor = errors.New("sso: an administrator must authenticate with a physical key or a passkey (WebAuthn)")

// Authorize turns a proven identity into a role: mapped groups only, and
// a strong factor for an administrator.
func (ms Mappings) Authorize(id Identity) (string, error) {
	role := ms.RoleFor(id.Groups)
	if role == "" {
		return "", errors.New("sso: none of this identity's groups gives access to GHOST")
	}
	if role == RoleAdmin && !id.StrongFactor {
		return "", ErrNoStrongFactor
	}
	return role, nil
}
