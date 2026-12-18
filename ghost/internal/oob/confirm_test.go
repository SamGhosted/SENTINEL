// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package oob

import (
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

func TestWitnessSourceAndConfirmer(t *testing.T) {
	const domain = "oob.inst.example"
	reg := NewRegistry(nil)
	src := &WitnessSource{Reg: reg, Domain: domain}

	witness, err := src.MintWitness("m-1", "req-1")
	if err != nil {
		t.Fatal(err)
	}
	tok, ok := TokenFromWitness(witness)
	if !ok {
		t.Fatalf("minted witness %q carries no token", witness)
	}

	c := NewConfirmer(reg)
	req := model.ActionRequest{Params: map[string]string{DefaultWitnessParam: witness}}

	// Before any callback: applies, but not confirmed.
	gotTok, confirmed, applies := c.ConfirmFor(req)
	if !applies || confirmed || gotTok != tok {
		t.Fatalf("pre-callback: token=%q confirmed=%v applies=%v", gotTok, confirmed, applies)
	}

	// After a recorded in-window callback: confirmed.
	if !reg.Record(Interaction{Token: tok, Protocol: ProtoDNS, At: time.Now().UTC()}) {
		t.Fatal("record should succeed")
	}
	if _, confirmed, _ := c.ConfirmFor(req); !confirmed {
		t.Fatal("confirmer must report the interaction after it is recorded")
	}
}

func TestConfirmerNoWitness(t *testing.T) {
	c := NewConfirmer(NewRegistry(nil))
	cases := []map[string]string{
		nil,
		{DefaultWitnessParam: ""},
		{DefaultWitnessParam: "not-a-token.example"},
		{"other": "gabc.oob.inst.example"},
	}
	for i, p := range cases {
		if _, _, applies := c.ConfirmFor(model.ActionRequest{Params: p}); applies {
			t.Errorf("case %d: must not apply", i)
		}
	}
}

func TestWitnessSourceRequiresDomain(t *testing.T) {
	src := &WitnessSource{Reg: NewRegistry(nil)}
	if _, err := src.MintWitness("m", "r"); err == nil {
		t.Fatal("a source without a domain must fail closed")
	}
}
