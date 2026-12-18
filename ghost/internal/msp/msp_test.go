// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package msp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestBoard(t *testing.T) {
	call := func(_ context.Context, sock, op, as string, _ any) (json.RawMessage, error) {
		switch {
		case op == "blue.health":
			return json.RawMessage(`{"status":"ok"}`), nil
		case sock == "/run/acme" && as == "expert-1":
			return json.RawMessage(`[{"severity":"high","sla":"late"},{"severity":"low","claimed_by":"expert-1","sla":"met","verdict":"true_positive"}]`), nil
		case sock == "/run/globex":
			return nil, errors.New("blue: this identity may not read this organization's data")
		}
		return json.RawMessage(`[]`), nil
	}
	rows := Board(context.Background(), []Client{{"Globex", "/run/globex"}, {"Initech", "/run/initech"}, {"Acme", "/run/acme"}}, "expert-1", call, 0)
	if rows[0].Client != "Acme" || rows[0].Late != 1 || rows[0].Unhandled != 1 || rows[0].Unverified != 1 || rows[0].Alerts["high"] != 1 || rows[0].Health != "ok" {
		t.Fatalf("%+v", rows[0])
	}
	var globex Row
	for _, r := range rows {
		if r.Client == "Globex" {
			globex = r
		}
	}
	if globex.Reachable || globex.Error == "" || globex.Alerts != nil {
		t.Fatalf("a client without a grant leaked data: %+v", globex)
	}
	p := filepath.Join(t.TempDir(), "clients.json")
	_ = os.WriteFile(p, []byte(`[{"name":"Acme","socket":"/run/acme"},{"name":"Acme","socket":"/run/b"}]`), 0o600)
	if _, err := LoadClients(p); err == nil {
		t.Fatal("repeated client accepted")
	}
	_ = os.WriteFile(p, []byte(`[{"name":"Acme","socket":"/run/acme"}]`), 0o600)
	if cs, err := LoadClients(p); err != nil || len(cs) != 1 {
		t.Fatal(err)
	}
}
