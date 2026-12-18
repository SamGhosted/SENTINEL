// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	data := t.TempDir()
	var out, errb bytes.Buffer
	if code := run([]string{"-data", data, "-key", filepath.Join(data, "k.key")}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "ledger valid: 21 entries") {
		t.Fatalf("output: %s", out.String())
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{{"extra"}, {"-ephemeral-key", "-key", "x.key"}} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 2 {
			t.Fatalf("%v: exit %d", args, code)
		}
	}
}

func pemKeyBody(t *testing.T) (pemKey, body string) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	pemKey = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	return pemKey, strings.Split(pemKey, "\n")[1]
}

// A key pasted into the environment is refused without being echoed and
// without anything being created from it.
func TestKeyInEnvironmentNotEchoed(t *testing.T) {
	pemKey, body := pemKeyBody(t)
	wd := t.TempDir()
	t.Chdir(wd)
	for _, env := range []string{"GHOST_SIGNING_KEY", "GHOST_SIGNING_KEY_FILE"} {
		t.Run(env, func(t *testing.T) {
			t.Setenv(env, pemKey)
			var out, errb bytes.Buffer
			if code := run([]string{"-data", filepath.Join(t.TempDir(), "d")}, &out, &errb); code == 0 {
				t.Fatal("ran with a key value as the key path")
			}
			if strings.Contains(out.String()+errb.String(), body) {
				t.Fatalf("key material echoed: %s", errb.String())
			}
		})
	}
	if ents, _ := os.ReadDir(wd); len(ents) != 0 {
		t.Fatalf("created %v", ents)
	}
}

// End to end with the real verifier binary: two ghostd runs on the same
// ledger, anchors kept aside, then ghost-verify checks chain, signatures and
// anchors and dumps the expected decisions; a tampered ledger is rejected.
func TestGhostVerifyEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("builds ghost-verify")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not available")
	}
	bin := filepath.Join(t.TempDir(), "ghost-verify")
	if b, err := exec.Command(goBin, "build", "-o", bin, "../ghost-verify").CombinedOutput(); err != nil { // #nosec G204 -- test
		t.Fatalf("build ghost-verify: %v\n%s", err, b)
	}

	data := filepath.Join(t.TempDir(), "data")
	anchors := filepath.Join(t.TempDir(), "anchors.jsonl")
	for i := 0; i < 2; i++ {
		var out, errb bytes.Buffer
		if code := run([]string{"-data", data, "-anchors", anchors}, &out, &errb); code != 0 {
			t.Fatalf("run %d: exit %d: %s", i, code, errb.String())
		}
	}
	if fi, err := os.Stat(filepath.Join(data, "dev-signing.key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("default key: %v %v", fi, err)
	}
	pub := filepath.Join(data, "ledger-pub.pem")
	ledger := filepath.Join(data, "ledger")

	verify := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		cmd := exec.Command(bin, args...) // #nosec G204 -- test
		cmd.Stdout, cmd.Stderr = &out, &errb
		err := cmd.Run()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return code, out.String(), errb.String()
	}

	code, out, errOut := verify("-key", pub, "-anchor", anchors, ledger)
	if code != 0 || !strings.Contains(out, "VALID: 42 entries, 2 signed checkpoints verified, 2 external anchors matched") {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}

	code, out, errOut = verify("-key", pub, "-anchor", anchors, "-dump", "-mandate", "demo-mandate", ledger)
	if code != 0 {
		t.Fatalf("dump: exit %d: %s", code, errOut)
	}
	outcomes := map[string]int{}
	sc := bufio.NewScanner(strings.NewReader(out))
	n := 0
	for sc.Scan() {
		var e struct {
			Event struct {
				Kind      string            `json:"kind"`
				RequestID string            `json:"request_id"`
				Data      map[string]string `json:"data"`
			} `json:"event"`
		}
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("dump line %q: %v", sc.Text(), err)
		}
		if e.Event.Kind != "decision" {
			continue // the other steps of the path are journaled too
		}
		outcomes[e.Event.RequestID+"="+e.Event.Data["outcome"]]++
		n++
	}
	// The unknown-mandate request is filtered out by -mandate.
	if n != 8 || outcomes["req-allow-scan=allow"] != 2 || outcomes["req-allow-passive=allow"] != 2 ||
		outcomes["req-deny-scope=deny"] != 2 || outcomes["req-deny-level=deny"] != 2 {
		t.Fatalf("dumped %d entries: %v", n, outcomes)
	}

	// Tamper: flip one outcome in the ledger; the verifier must say invalid.
	segs, _ := filepath.Glob(filepath.Join(ledger, "segment-*.jsonl"))
	if len(segs) == 0 {
		t.Fatal("no segment")
	}
	b, _ := os.ReadFile(segs[0])
	forged := bytes.Replace(b, []byte(`"outcome":"deny"`), []byte(`"outcome":"allow"`), 1)
	if bytes.Equal(forged, b) {
		t.Fatal("nothing to tamper with")
	}
	if err := os.WriteFile(segs[0], forged, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := verify("-key", pub, "-anchor", anchors, ledger); code != 1 {
		t.Fatalf("tampered ledger: exit %d\n%s", code, out)
	}
}
