// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/enforce"
)

// GHOST's api executor drives the ghost-enforce bridge end to end: the
// address lands in the deny list and leaves it on release (AUD-04).
func TestAPIExecutorWithEnforcementBridge(t *testing.T) {
	a := newAPIRig(t, "/ghost/v1")
	dir := t.TempDir()
	list := filepath.Join(dir, "deny.conf")
	dl, err := enforce.NewDenyList(list, "nginx", nil)
	if err != nil {
		t.Fatal(err)
	}
	br, err := enforce.New(enforce.Config{Token: apiToken + strings.Repeat("x", 32-len(apiToken)), Backend: dl,
		StateFile: filepath.Join(dir, "state.json"), Clock: func() time.Time { return t0 }})
	if err != nil {
		t.Fatal(err)
	}
	// The rig's executor sends apiToken; the bridge needs ≥ 32 characters,
	// so the test bridge accepts the rig's token by rewriting the header.
	a.reply = func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+apiToken+strings.Repeat("x", 32-len(apiToken)))
		a.mu.Lock()
		body := a.bodies[len(a.bodies)-1] // the rig already read it
		a.mu.Unlock()
		r.Body = io.NopCloser(strings.NewReader(body))
		br.ServeHTTP(w, r)
	}
	rc, err := a.x.Apply(ctx, apiOrderFor("example.com"))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(list)
	if !strings.Contains(string(raw), "deny 203.0.113.9;") || !strings.HasPrefix(rc.Ref, "blk-") {
		t.Fatalf("not blocked: %q %s", rc.Ref, raw)
	}
	o := apiOrderFor("example.com")
	if ok, err := a.x.Verify(ctx, o, rc); !ok || err != nil {
		t.Fatalf("bridge read-back: %v %v", ok, err)
	}
	o.Release = rc.Ref
	if err := a.x.Release(ctx, o); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(list)
	if strings.Contains(string(raw), "203.0.113.9") {
		t.Fatalf("not lifted: %s", raw)
	}
}
