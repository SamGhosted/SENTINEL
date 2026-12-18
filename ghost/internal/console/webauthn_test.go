// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/pquerna/otp/totp"
)

// authenticator is a virtual WebAuthn authenticator (ES256, "none"
// attestation), standing for a physical key in tests.
type authenticator struct {
	key     *ecdsa.PrivateKey
	id      []byte
	counter uint32
	rpID    string
	origin  string
}

var b64 = base64.RawURLEncoding

func (a *authenticator) authData(flags byte, attested bool) []byte {
	h := sha256.Sum256([]byte(a.rpID))
	out := append(h[:], flags)
	out = binary.BigEndian.AppendUint32(out, a.counter)
	if attested {
		out = append(out, make([]byte, 16)...) // AAGUID
		out = binary.BigEndian.AppendUint16(out, uint16(len(a.id)))
		out = append(out, a.id...)
		// Uncompressed point 0x04 || X || Y (ecdsa.PublicKey.Bytes, Go 1.25+).
		pt, err := a.key.PublicKey.Bytes()
		if err != nil {
			panic(err)
		}
		x, y := pt[1:33], pt[33:65]
		cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
		out = append(out, cose...)
	}
	return out
}

func challengeOf(t *testing.T, raw []byte) string {
	var o struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(raw, &o); err != nil || o.PublicKey.Challenge == "" {
		t.Fatalf("options: %s", raw)
	}
	return o.PublicKey.Challenge
}

func (a *authenticator) create(t *testing.T, opts []byte) map[string]any {
	cd, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": challengeOf(t, opts), "origin": a.origin})
	att, _ := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": a.authData(0x45, true)})
	return map[string]any{"id": b64.EncodeToString(a.id), "rawId": b64.EncodeToString(a.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(cd), "attestationObject": b64.EncodeToString(att)}}
}

func (a *authenticator) get(t *testing.T, opts []byte) map[string]any {
	a.counter++
	cd, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": challengeOf(t, opts), "origin": a.origin})
	ad := a.authData(0x05, false)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	return map[string]any{"id": b64.EncodeToString(a.id), "rawId": b64.EncodeToString(a.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(ad), "signature": b64.EncodeToString(sig)}}
}

func newAuthenticator() *authenticator {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := make([]byte, 16)
	rand.Read(id)
	return &authenticator{key: k, id: id, rpID: "ghost.labo", origin: "https://ghost.labo"}
}

func pwLogin(t *testing.T, c *client, user, pw, secret string) map[string]string {
	code, _ := totp.GenerateCode(secret, time.Now())
	r := c.do("POST", "/api/login", map[string]string{"User": user, "Password": pw, "Code": code})
	var out map[string]string
	json.Unmarshal(r.Body.Bytes(), &out)
	out["_code"] = string(rune('0' + r.Code/100))
	return out
}

// TestPhysicalKeyLogin is E18's criterion "login with a WebAuthn physical
// key": a key is registered, then required after the password and TOTP;
// a wrong key, a replayed assertion and an administrator without a key
// (when required) are refused.
func TestPhysicalKeyLogin(t *testing.T) {
	w, err := OpenWorkspace(t.TempDir(), "Labo")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	pw, uri, _ := w.Accounts.Create("sam", RoleAdmin)
	u, _ := url.Parse(uri)
	sec := u.Query().Get("secret")
	h := New(Config{Workspace: w, Keys: KeysConfig{RPID: "ghost.labo", Origins: []string{"https://ghost.labo"}}})
	admin := login(t, h, "sam", [2]string{pw, sec})
	key := newAuthenticator()
	r := admin.do("POST", "/api/keys/register/begin", map[string]string{})
	if r.Code != 200 {
		t.Fatalf("register begin: %d %s", r.Code, r.Body)
	}
	r = admin.do("POST", "/api/keys/register/finish", key.create(t, r.Body.Bytes()))
	if r.Code != 200 {
		t.Fatalf("register finish: %d %s", r.Code, r.Body)
	}
	// Password + TOTP now asks for the key.
	c := &client{t: t, h: h}
	step := pwLogin(t, c, "sam", pw, sec)
	if step["next"] != "key" || step["pending"] == "" {
		t.Fatalf("no key step: %v", step)
	}
	r = c.do("POST", "/api/login/key/begin", map[string]string{"Pending": step["pending"]})
	if r.Code != 200 {
		t.Fatalf("login begin: %d %s", r.Code, r.Body)
	}
	opts := r.Body.Bytes()
	assertion := key.get(t, opts)
	r = c.do("POST", "/api/login/key/finish?pending="+url.QueryEscape(step["pending"]), assertion)
	if r.Code != 200 || !strings.Contains(r.Body.String(), `"role":"admin"`) {
		t.Fatalf("login finish: %d %s", r.Code, r.Body)
	}
	// The same assertion again: refused (one attempt per step).
	if r := c.do("POST", "/api/login/key/finish?pending="+url.QueryEscape(step["pending"]), assertion); r.Code != 401 {
		t.Fatalf("replay: %d", r.Code)
	}
	// Another key (not registered): refused.
	step = pwLogin(t, c, "sam", pw, sec)
	r = c.do("POST", "/api/login/key/begin", map[string]string{"Pending": step["pending"]})
	other := newAuthenticator()
	if r := c.do("POST", "/api/login/key/finish?pending="+url.QueryEscape(step["pending"]), other.get(t, r.Body.Bytes())); r.Code != 401 {
		t.Fatalf("unknown key: %d %s", r.Code, r.Body)
	}
	// Key from another origin (phishing site): refused.
	step = pwLogin(t, c, "sam", pw, sec)
	r = c.do("POST", "/api/login/key/begin", map[string]string{"Pending": step["pending"]})
	key.origin = "https://ghost-labo.evil"
	if r := c.do("POST", "/api/login/key/finish?pending="+url.QueryEscape(step["pending"]), key.get(t, r.Body.Bytes())); r.Code != 401 {
		t.Fatalf("phishing origin: %d", r.Code)
	}
	// With the key required for administrators, an admin without a key is refused.
	pw2, uri2, _ := w.Accounts.Create("lea", RoleAdmin)
	u2, _ := url.Parse(uri2)
	h2 := New(Config{Workspace: w, Keys: KeysConfig{RPID: "ghost.labo", Origins: []string{"https://ghost.labo"}, RequireAdminKey: true}})
	if out := pwLogin(t, &client{t: t, h: h2}, "lea", pw2, u2.Query().Get("secret")); out["_code"] != "4" || !strings.Contains(out["error"], "clé physique") {
		t.Fatalf("admin without key: %v", out)
	}
	// A broken key configuration refuses rather than lets through.
	h3 := New(Config{Workspace: w, Keys: KeysConfig{RPID: "ghost.labo", Origins: []string{"::bad::"}, RequireAdminKey: true}})
	if out := pwLogin(t, &client{t: t, h: h3}, "lea", pw2, u2.Query().Get("secret")); out["_code"] == "2" {
		t.Fatalf("broken configuration let an admin in: %v", out)
	}
}
