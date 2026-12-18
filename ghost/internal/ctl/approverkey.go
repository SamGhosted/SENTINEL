// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/approval"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
)

// An approver's personal key: an Ed25519 private key (base64, 64 bytes, the
// format ghostd approval sign reads) from which the post-quantum hybrid key
// is derived (pqsig.FromEd25519 under ApprovalKeyLabel). It is created and
// kept on the approver's own computer (ghost-cle); GHOST and its console
// only ever see the public key and the signatures.
const (
	// ApprovalKeyLabel derives the hybrid approval key (same as ghostd's).
	ApprovalKeyLabel = "ghost.approval.mldsa65.v1"
	// ApprovalContext is the signing context of an approval.
	ApprovalContext = "ghost.approval.v1"
	// MandateFormContext is the signing context of a mandate form.
	MandateFormContext = "ghost.mandateform.v1"
	// FormSignatureField is the form line that carries the signature.
	FormSignatureField = "signature_admin"
)

// NewApproverKey creates a personal key. It returns the private key file
// content and the public key to register (base64).
func NewApproverKey() (privFile, public string, err error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	k, err := pqsig.FromEd25519(priv, ApprovalKeyLabel)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv) + "\n", base64.StdEncoding.EncodeToString(k.Public().Bytes()), nil
}

// ReadApproverKey reads a private key file and returns the hybrid key.
func ReadApproverKey(content []byte) (*pqsig.PrivateKey, error) {
	priv, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(content)))
	if err != nil || len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("le fichier de clé doit contenir une clé privée Ed25519 en base64 (64 octets)")
	}
	return pqsig.FromEd25519(ed25519.PrivateKey(priv), ApprovalKeyLabel)
}

// DecodeRequestFile reads a request as echoed by submit or downloaded from
// the console (either the request itself or {"request": …}).
func DecodeRequestFile(raw []byte) (RequestJSON, error) {
	var probe struct {
		Request *json.RawMessage `json:"request"`
	}
	if json.Unmarshal(raw, &probe) == nil && probe.Request != nil {
		raw = *probe.Request
	}
	var r RequestJSON
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return r, fmt.Errorf("request: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return r, errors.New("request: unexpected data after the JSON value")
	}
	return r, nil
}

// SignApproval returns the base64 approval signature of who (key keyID) on
// req, to paste in the console.
func SignApproval(k *pqsig.PrivateKey, who, keyID string, req RequestJSON) (string, error) {
	n, ok := policy.NormalizeSubject(who)
	if !ok {
		return "", errors.New("identité invalide")
	}
	action := req.Action(time.Now(), func() string { return req.ID })
	sig, err := k.Sign(ApprovalContext, approval.ApprovalSigningMessage(n, keyID, action.Digest()))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// formBody is the signed part of a form: every line but the signature
// line, with line ends normalized and trailing blanks removed.
func formBody(form []byte) []byte {
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(string(form), "\r\n", "\n"), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), FormSignatureField+":") {
			continue
		}
		out = append(out, strings.TrimRight(l, " \t"))
	}
	return []byte(strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n")
}

func formMessage(who, keyID string, form []byte) []byte {
	d := sha256.Sum256(formBody(form))
	return []byte(fmt.Sprintf("%s\n%s\n%s\n%x", MandateFormContext, who, keyID, d))
}

// SignMandateForm returns the form with the signature line of who
// appended (any earlier signature line is replaced).
func SignMandateForm(k *pqsig.PrivateKey, who, keyID string, form []byte) ([]byte, error) {
	n, ok := policy.NormalizeSubject(who)
	if !ok || strings.ContainsAny(keyID, " \t\n") || keyID == "" {
		return nil, errors.New("identité ou identifiant de clé invalide")
	}
	if _, err := ParseMandateForm(form); err != nil {
		return nil, err
	}
	sig, err := k.Sign(MandateFormContext, formMessage(n, keyID, form))
	if err != nil {
		return nil, err
	}
	return append(formBody(form), []byte(fmt.Sprintf("%s: %s %s %s\n", FormSignatureField, n, keyID, base64.StdEncoding.EncodeToString(sig)))...), nil
}

// VerifyMandateForm checks the form's signature: it must come from an
// instance administrator, with an approval key already registered in w. It
// returns who signed. The keys the form itself declares never count: only
// keys registered before it can vouch for it.
func VerifyMandateForm(w World, form []byte) (string, error) {
	var line string
	for _, l := range strings.Split(strings.ReplaceAll(string(form), "\r\n", "\n"), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), FormSignatureField+":") {
			if line != "" {
				return "", errors.New("formulaire : plusieurs signatures")
			}
			line = strings.TrimSpace(l)
		}
	}
	if line == "" {
		return "", errors.New("formulaire non signé : un administrateur d'instance le signe avec sa clé personnelle (ghost-cle signer-formulaire)")
	}
	p := strings.Fields(strings.TrimPrefix(line, FormSignatureField+":"))
	if len(p) != 3 {
		return "", errors.New("formulaire : ligne de signature illisible")
	}
	who, ok := policy.NormalizeSubject(p[0])
	if !ok {
		return "", errors.New("formulaire : signataire invalide")
	}
	admin := false
	for _, a := range w.InstanceAdmins {
		if n, ok := policy.NormalizeSubject(a); ok && n == who {
			admin = true
		}
	}
	if !admin {
		return "", fmt.Errorf("formulaire signé par %s, qui n'est pas administrateur de l'instance", who)
	}
	sig, err := base64.StdEncoding.DecodeString(p[2])
	if err != nil {
		return "", errors.New("formulaire : signature illisible")
	}
	for _, k := range w.ApprovalKeys {
		n, _ := policy.NormalizeSubject(k.Subject)
		if n != who || k.KeyID != p[1] {
			continue
		}
		pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err == nil && pqsig.VerifyAny(pub, MandateFormContext, formMessage(who, p[1], form), sig) {
			return who, nil
		}
		return "", errors.New("formulaire : la signature ne correspond pas (formulaire modifié après signature, ou mauvaise clé)")
	}
	return "", fmt.Errorf("formulaire : la clé %s de %s n'est pas enregistrée sur ce serveur (une seule fois : sudo ghost-perimetre --cle-admin)", p[1], who)
}
