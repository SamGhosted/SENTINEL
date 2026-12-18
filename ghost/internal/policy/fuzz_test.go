// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package policy

import (
	"bytes"
	"crypto/ed25519"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// FuzzNormalizeTarget checks that normalization is idempotent, yields
// printable lower-case ASCII, gives addresses their netip canonical form, and
// that an exclusion always covers the identifier it names.
func FuzzNormalizeTarget(f *testing.F) {
	for _, s := range []string{
		"example.org", "EXAMPLE.ORG.", "exämple.org", "xn--exmple-cua.org", "192.0.2.0/24",
		"192.0.2.5/24", "::ffff:192.0.2.1", "::ffff:192.0.2.0/120", "2001:DB8::1", "fe80::1%eth0",
		"0x7f.1", "2130706433", "1.2.3", "a..b", "-a.org", "https://github.com/Org/Repo",
		"[::1]", "Kexample.org", "example.org\x00", " a.b ", "",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, err := NormalizeTarget(s)
		if err != nil {
			return
		}
		if n2, err := NormalizeTarget(n); err != nil || n2 != n {
			t.Fatalf("not idempotent: %q -> %q -> %q (%v)", s, n, n2, err)
		}
		if n == "" || n != strings.ToLower(n) {
			t.Fatalf("%q -> %q: empty or not lower case", s, n)
		}
		for i := 0; i < len(n); i++ {
			if n[i] < 0x21 || n[i] > 0x7e {
				t.Fatalf("%q -> %q: non printable ASCII", s, n)
			}
		}
		if p, ok := targetPrefix(n); ok {
			if p.Addr().Is4In6() || p.Addr().Zone() != "" || p != p.Masked() {
				t.Fatalf("%q -> %q: non canonical prefix", s, n)
			}
			if a, err := netip.ParseAddr(n); err == nil && a.String() != n {
				t.Fatalf("%q -> %q: not the canonical address text %q", s, n, a)
			}
		}
		if !covers(n, n) {
			t.Fatalf("exclusion %q does not cover itself", n)
		}
		// Two spellings that normalize alike are one target: a sub-domain
		// is never equal to its parent.
		if i := strings.Index(n, "."); i > 0 && isHostname(n) {
			if parent, err := NormalizeTarget(n[i+1:]); err == nil && parent == n {
				t.Fatalf("sub-domain %q equals its parent", n)
			}
		}
	})
}

func fuzzToken(id, mandate string, digest []byte, addrs, protos string, ports []byte, rate int64, iss, exp int64, key string) model.ExecutionToken {
	t := model.ExecutionToken{RequestID: id, MandateID: mandate, MaxRate: int(rate), KeyID: key,
		IssuedAt: time.Unix(0, iss).UTC(), ExpiresAt: time.Unix(0, exp).UTC()}
	copy(t.RequestDigest[:], digest)
	if addrs != "" {
		t.Addresses = strings.Split(addrs, "|")
	}
	if protos != "" {
		t.Protocols = strings.Split(protos, "|")
	}
	for _, p := range ports {
		t.Ports = append(t.Ports, int(p))
	}
	return t
}

// FuzzTokenSigningBytes checks that the signed encoding is injective: two
// tokens with the same encoding are the same token. A collision would let a
// signature on one token validate another.
func FuzzTokenSigningBytes(f *testing.F) {
	f.Add("r1", "m1", []byte{1}, "192.0.2.0/24|198.51.100.7", "tcp", []byte{80}, int64(10), int64(1), int64(2), "k",
		"r1", "m1", []byte{1}, "192.0.2.0/24|198.51.100.7", "tcp", []byte{80}, int64(10), int64(1), int64(2), "k")
	f.Add("r1", "m1", []byte{1}, "a|b", "tcp", []byte{}, int64(1), int64(1), int64(2), "k",
		"r1", "m1", []byte{1}, "a", "b|tcp", []byte{}, int64(1), int64(1), int64(2), "k")
	f.Add("ab", "", []byte{}, "", "", []byte{}, int64(0), int64(0), int64(0), "",
		"a", "b", []byte{}, "", "", []byte{}, int64(0), int64(0), int64(0), "")
	f.Fuzz(func(t *testing.T,
		id1, m1 string, d1 []byte, a1, p1 string, ports1 []byte, rate1, iss1, exp1 int64, k1 string,
		id2, m2 string, d2 []byte, a2, p2 string, ports2 []byte, rate2, iss2, exp2 int64, k2 string) {
		t1 := fuzzToken(id1, m1, d1, a1, p1, ports1, rate1, iss1, exp1, k1)
		t2 := fuzzToken(id2, m2, d2, a2, p2, ports2, rate2, iss2, exp2, k2)
		if bytes.Equal(tokenSigningBytes(t1), tokenSigningBytes(t2)) && !reflect.DeepEqual(t1, t2) {
			t.Fatalf("encoding collision:\n%+v\n%+v", t1, t2)
		}
	})
}

// FuzzVerifyToken signs a valid token, applies a fuzzed change to it, and
// checks VerifyToken accepts the result only if nothing signed changed.
func FuzzVerifyToken(f *testing.F) {
	_, edPriv, _ := ed25519.GenerateKey(nil)
	hk, _ := TokenHybridKey(edPriv)
	pub := ed25519.PublicKey(hk.Public().Bytes())
	base := model.ExecutionToken{
		RequestID: "r1", MandateID: "m1", Addresses: []string{"192.0.2.0/24", "198.51.100.7"},
		Ports: []int{80, 443}, Protocols: []string{"tcp"}, MaxRate: 10,
		IssuedAt: t0, ExpiresAt: t0.Add(DefaultTokenTTL), KeyID: KeyID(pub),
	}
	base.Signature, _ = hk.Sign("ghost.policy.v1", tokenSigningBytes(base))
	f.Add(uint8(0), "r2", int64(1), []byte{0})
	f.Add(uint8(3), "203.0.113.1", int64(22), []byte{1})
	f.Fuzz(func(t *testing.T, field uint8, s string, n int64, sig []byte) {
		k := base
		k.Addresses = append([]string(nil), base.Addresses...)
		k.Ports = append([]int(nil), base.Ports...)
		k.Protocols = append([]string(nil), base.Protocols...)
		k.Signature = append([]byte(nil), base.Signature...)
		switch field % 10 {
		case 0:
			k.RequestID = s
		case 1:
			k.MandateID = s
		case 2:
			if len(sig) > 0 {
				k.RequestDigest[int(sig[0])%32] ^= 1 | sig[0]
			}
		case 3:
			k.Addresses = append(k.Addresses, s)
		case 4:
			k.Ports = append(k.Ports, int(n))
		case 5:
			k.Protocols = []string{s}
		case 6:
			k.MaxRate = int(n)
		case 7:
			k.ExpiresAt = k.ExpiresAt.Add(time.Duration(n))
		case 8:
			k.IssuedAt = k.IssuedAt.Add(time.Duration(n))
		case 9:
			k.Signature = sig
		}
		err := VerifyToken(pub, k, t0.Add(time.Second))
		unchanged := reflect.DeepEqual(k, base)
		if err == nil && !unchanged {
			t.Fatalf("modified token accepted: %+v", k)
		}
		if err != nil && unchanged {
			t.Fatalf("unchanged token refused: %v", err)
		}
	})
}
