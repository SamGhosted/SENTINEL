// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/approval"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

const filledForm = `mandat: m-acme
organisation: acme
niveau: 3
machines: 10.0.0.30
contact: soc@acme.local
operateurs: sam
approbateurs_auditeur: sam
signataire_nom: Ana Martin
signataire_fonction: DSI
signataire_date: 2026-12-18
j_autorise: oui
`

func TestMandateFormSignature(t *testing.T) {
	priv, pub, err := NewApproverKey()
	if err != nil {
		t.Fatal(err)
	}
	k, err := ReadApproverKey([]byte(priv))
	if err != nil {
		t.Fatal(err)
	}
	w := World{InstanceAdmins: []string{"sam"}, ApprovalKeys: []WorldApprovalKey{{Subject: "sam", KeyID: "sam-k1", PublicKey: pub}}}
	signed, err := SignMandateForm(k, "sam", "sam-k1", []byte(filledForm))
	if err != nil {
		t.Fatal(err)
	}
	if who, err := VerifyMandateForm(w, signed); err != nil || who != "sam" {
		t.Fatalf("%q %v", who, err)
	}
	if _, err := ParseMandateForm(signed); err != nil {
		t.Fatal("a signed form no longer parses:", err)
	}
	// CRLF from a Windows editor does not break the signature.
	if _, err := VerifyMandateForm(w, []byte(strings.ReplaceAll(string(signed), "\n", "\r\n"))); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		form []byte
		w    World
		want string
	}{
		"tampered":       {[]byte(strings.Replace(string(signed), "10.0.0.30", "10.0.0.31", 1)), w, "ne correspond pas"},
		"added key":      {[]byte(strings.Replace(string(signed), "j_autorise: oui", "j_autorise: oui\ncle: eve eve-k1 "+pub, 1)), w, "ne correspond pas"},
		"unsigned":       {[]byte(filledForm), w, "non signé"},
		"not an admin":   {signed, World{InstanceAdmins: []string{"bob"}, ApprovalKeys: w.ApprovalKeys}, "pas administrateur"},
		"unknown key":    {signed, World{InstanceAdmins: []string{"sam"}}, "pas enregistrée"},
		"two signatures": {[]byte(string(signed) + string(signed[strings.LastIndex(strings.TrimRight(string(signed), "\n"), "\n")+1:])), w, "plusieurs"},
	} {
		if _, err := VerifyMandateForm(c.w, c.form); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// ghost-cle's approval signature is accepted by GHOST's own verifier.
func TestApprovalSignatureVerifies(t *testing.T) {
	priv, pub, _ := NewApproverKey()
	k, _ := ReadApproverKey([]byte(priv))
	at := time.Now().UTC().Truncate(time.Second)
	req := RequestJSON{CreatedAt: &at, ID: "r1", Mandate: "m-acme", Engine: "investigate", Technique: "resource-characterization", As: "sam",
		Targets: []string{"acme-10-0-0-30"}, Level: LevelJSON(model.L4)}
	sig, err := SignApproval(k, "ana", "ana-k1", req)
	if err != nil {
		t.Fatal(err)
	}
	reg := approval.NewMemKeyRegistry()
	raw, _ := base64.StdEncoding.DecodeString(pub)
	if err := reg.Add("ana", "ana-k1", raw); err != nil {
		t.Fatal(err)
	}
	v, err := approval.NewKeyedVerifier(reg, model.L4)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := base64.StdEncoding.DecodeString(sig)
	action := req.Action(time.Now(), func() string { return req.ID })
	a := model.Approval{RequestDigest: action.Digest(), Approver: "ana", Signature: model.Signature{Signer: "ana", KeyID: "ana-k1", Signature: s}}
	if err := v.VerifyApproval(context.Background(), a, action); err != nil {
		t.Fatal(err)
	}
}
