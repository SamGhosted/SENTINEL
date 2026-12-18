// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package signer isolates the issuer signing key (architecture §9: signing
// keys live in a dedicated environment, separated from the rest).
//
// The key is held by a separate process (cmd/sentinel-signer) reachable only
// through a Unix socket. That process accepts a single operation, "sign this
// alert", and **re-validates** the alert (format, country, category, zone,
// validity) against its own certificate before signing: a compromised web
// service cannot obtain a signature outside the issuer's jurisdiction.
// A hardware vault (PKCS#11 / HSM, D11) can later replace the key file
// behind the same interface.
package signer

import (
	"bufio"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/alert"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/wire"
)

// LoadKeyFile reads an Ed25519 seed (64 hex chars) from a file that must not
// be readable by group or others. Keys never come from the repository.
func LoadKeyFile(path string) (ed25519.PrivateKey, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("signer: key file permissions too open (want 0600)")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("signer: invalid key file")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// Local signs in-process (tests and development only).
type Local struct {
	Key ed25519.PrivateKey
}

// SignAlert implements alert.Signer.
func (l Local) SignAlert(msg []byte) ([]byte, error) { return wire.Sign(l.Key, wire.LabelAlert, msg) }

// PublicKeyHex implements alert.Signer.
func (l Local) PublicKeyHex() string {
	return hex.EncodeToString(l.Key.Public().(ed25519.PublicKey))
}

// Policy is enforced by the isolated signer before every signature.
type Policy struct {
	Cert          *alert.Cert
	MaxPerMinute  int
	Now           func() time.Time
	mu            sync.Mutex
	windowStart   time.Time
	countInWindow int
}

func (p *Policy) allow() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.Now()
	if now.Sub(p.windowStart) >= time.Minute {
		p.windowStart, p.countInWindow = now, 0
	}
	if p.countInWindow >= p.MaxPerMinute {
		return false
	}
	p.countInWindow++
	return true
}

// Check validates a message to sign: cert digest || alert JSON.
func (p *Policy) Check(msg []byte) error {
	d := p.Cert.Digest()
	if len(msg) < 33 || len(msg) > 32+alert.MaxPayload || string(msg[:32]) != string(d[:]) {
		return errors.New("signer: message not bound to this issuer certificate")
	}
	var a alert.Alert
	dec := json.NewDecoder(strings.NewReader(string(msg[32:])))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return fmt.Errorf("signer: payload: %w", err)
	}
	if err := a.Validate(); err != nil {
		return fmt.Errorf("signer: %w", err)
	}
	return p.Cert.CheckJurisdiction(&a, uint64(p.Now().Unix()))
}

type request struct {
	Op  string `json:"op"`
	Msg []byte `json:"msg"`
}

type response struct {
	Sig []byte `json:"sig,omitempty"`
	Pub string `json:"pub,omitempty"`
	Err string `json:"err,omitempty"`
}

// Serve answers requests on a listener until it is closed.
func Serve(l net.Listener, key ed25519.PrivateKey, p *Policy) error {
	pubHex := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	if pubHex != p.Cert.Body.Key {
		return errors.New("signer: key does not match certificate")
	}
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			r := bufio.NewReader(&limited{c, 64 * 1024})
			var req request
			if err := json.NewDecoder(r).Decode(&req); err != nil {
				_ = json.NewEncoder(c).Encode(response{Err: "bad request"})
				return
			}
			var resp response
			switch req.Op {
			case "pub":
				resp.Pub = pubHex
			case "sign-alert":
				if !p.allow() {
					resp.Err = "rate limited"
				} else if err := p.Check(req.Msg); err != nil {
					resp.Err = err.Error()
				} else if sig, err := wire.Sign(key, wire.LabelAlert, req.Msg); err != nil {
					resp.Err = "sign failed"
				} else {
					resp.Sig = sig
				}
			default:
				resp.Err = "unknown operation"
			}
			_ = json.NewEncoder(c).Encode(resp)
		}()
	}
}

type limited struct {
	c net.Conn
	n int
}

func (l *limited) Read(b []byte) (int, error) {
	if l.n <= 0 {
		return 0, errors.New("request too large")
	}
	if len(b) > l.n {
		b = b[:l.n]
	}
	n, err := l.c.Read(b)
	l.n -= n
	return n, err
}

// Client talks to an isolated signer over a Unix socket.
type Client struct {
	Path string
	pub  string
}

func (c *Client) call(req request) (response, error) {
	conn, err := net.DialTimeout("unix", c.Path, 5*time.Second)
	if err != nil {
		return response{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return response{}, err
	}
	var resp response
	if err := json.NewDecoder(bufio.NewReader(conn)).Decode(&resp); err != nil {
		return response{}, err
	}
	if resp.Err != "" {
		return resp, errors.New(resp.Err)
	}
	return resp, nil
}

// SignAlert implements alert.Signer.
func (c *Client) SignAlert(msg []byte) ([]byte, error) {
	r, err := c.call(request{Op: "sign-alert", Msg: msg})
	if err != nil {
		return nil, err
	}
	if len(r.Sig) != ed25519.SignatureSize {
		return nil, errors.New("signer: bad signature length")
	}
	return r.Sig, nil
}

// PublicKeyHex implements alert.Signer (cached).
func (c *Client) PublicKeyHex() string {
	if c.pub == "" {
		if r, err := c.call(request{Op: "pub"}); err == nil {
			c.pub = r.Pub
		}
	}
	return c.pub
}
