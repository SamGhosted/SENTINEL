// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package sso

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
)

// SAMLConfig configures a SAML 2.0 identity provider (ADFS, Entra ID,
// Keycloak…). The IdP metadata is downloaded once out of band and kept in
// the workspace; the SP key comes from the vault.
type SAMLConfig struct {
	Name        string
	EntityID    string // https://<console>/api/sso/saml/metadata
	ACSURL      string // https://<console>/api/sso/saml/acs
	IDPMetadata []byte
	Key         crypto.Signer
	Certificate *x509.Certificate
	GroupsAttr  string // default "groups" (also accepts the usual claim URIs)
	NameAttr    string
	// StrongContexts are the AuthnContextClassRef values attesting a
	// phishing-resistant factor (e.g. a provider's FIDO2 class, X509).
	StrongContexts []string
}

// SAML is a SAML 2.0 provider (SP-initiated, HTTP-Redirect request,
// HTTP-POST response, signed assertion required).
type SAML struct {
	cfg SAMLConfig
	sp  *saml.ServiceProvider
}

// NewSAML builds the service provider.
func NewSAML(c SAMLConfig) (*SAML, error) {
	if !strings.HasPrefix(c.ACSURL, "https://") || c.EntityID == "" || c.Key == nil || c.Certificate == nil {
		return nil, errors.New("sso: SAML needs an https ACS URL, an entity ID, a key and a certificate")
	}
	md, err := samlsp.ParseMetadata(c.IDPMetadata)
	if err != nil {
		return nil, fmt.Errorf("sso: IdP metadata: %w", err)
	}
	acs, err := url.Parse(c.ACSURL)
	if err != nil {
		return nil, err
	}
	meta, _ := url.Parse(c.EntityID)
	if c.GroupsAttr == "" {
		c.GroupsAttr = "groups"
	}
	if len(c.StrongContexts) == 0 {
		c.StrongContexts = []string{"urn:oasis:names:tc:SAML:2.0:ac:classes:X509", "http://schemas.microsoft.com/claims/multipleauthn"}
	}
	sp := &saml.ServiceProvider{EntityID: c.EntityID, Key: c.Key, Certificate: c.Certificate, AcsURL: *acs, MetadataURL: *meta, IDPMetadata: md,
		AuthnNameIDFormat: saml.UnspecifiedNameIDFormat}
	return &SAML{cfg: c, sp: sp}, nil
}

func (s *SAML) Name() string { return s.cfg.Name }

// Metadata is the SP metadata to give to the IdP.
func (s *SAML) Metadata() *saml.EntityDescriptor { return s.sp.Metadata() }

// Begin makes the AuthnRequest and returns the IdP's redirect URL.
func (s *SAML) Begin(st *State) (string, error) {
	req, err := s.sp.MakeAuthenticationRequest(s.sp.GetSSOBindingLocation(saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return "", err
	}
	st.RequestID = req.ID
	u, err := req.Redirect(st.State, s.sp)
	if err != nil {
		return "", err
	}
	return u.String(), nil
}

var groupURIs = []string{"http://schemas.microsoft.com/ws/2008/06/identity/claims/groups", "http://schemas.xmlsoap.org/claims/Group", "memberOf"}

// Finish verifies the posted response: signature, audience, recipient,
// validity, and that it answers this request.
func (s *SAML) Finish(_ context.Context, answer map[string]string, st State) (Identity, error) {
	if answer["RelayState"] != st.State {
		return Identity{}, errors.New("sso: state mismatch")
	}
	raw, err := base64.StdEncoding.DecodeString(answer["SAMLResponse"])
	if err != nil {
		return Identity{}, errors.New("sso: SAMLResponse is not base64")
	}
	a, err := s.sp.ParseXMLResponse(raw, []string{st.RequestID}, s.sp.AcsURL)
	if err != nil {
		var ie *saml.InvalidResponseError
		if errors.As(err, &ie) {
			return Identity{}, fmt.Errorf("sso: SAML response refused: %v", ie.PrivateErr)
		}
		return Identity{}, fmt.Errorf("sso: SAML response refused: %w", err)
	}
	id := Identity{}
	if a.Subject != nil && a.Subject.NameID != nil {
		id.Subject, id.Name = a.Subject.NameID.Value, a.Subject.NameID.Value
	}
	for _, as := range a.AttributeStatements {
		for _, at := range as.Attributes {
			var vals []string
			for _, v := range at.Values {
				vals = append(vals, v.Value)
			}
			switch {
			case at.Name == s.cfg.GroupsAttr || at.FriendlyName == s.cfg.GroupsAttr || contains(groupURIs, at.Name):
				id.Groups = append(id.Groups, vals...)
			case s.cfg.NameAttr != "" && at.Name == s.cfg.NameAttr && len(vals) > 0:
				id.Name = vals[0]
			case (at.Name == "email" || strings.HasSuffix(at.Name, "/emailaddress")) && len(vals) > 0:
				id.Email = vals[0]
			}
		}
	}
	for _, an := range a.AuthnStatements {
		if an.AuthnContext.AuthnContextClassRef != nil {
			id.StrongFactor = id.StrongFactor || contains(s.cfg.StrongContexts, an.AuthnContext.AuthnContextClassRef.Value)
		}
	}
	if id.Subject == "" {
		return Identity{}, errors.New("sso: the assertion names no subject")
	}
	return id, nil
}
