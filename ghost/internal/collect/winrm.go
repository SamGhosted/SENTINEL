// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/masterzen/winrm"

	"github.com/SamGhosted/SENTINEL/ghost/internal/vault"
)

// WinRMRunner runs GHOST's Windows collector (collect-windows.ps1) over
// WinRM, for Windows machines without the agent (E2). HTTPS only (port 5986),
// the server certificate checked against the CA the administrator gives
// (CACert, PEM): no "insecure" mode. Authentication: NTLMv2 with a read-only
// account from the vault. The script goes on standard input of
// "powershell -Command -"; no other command is ever run.
type WinRMRunner struct {
	Cred    vault.Secret
	CACert  []byte // PEM; required
	Port    int    // default 5986
	Timeout time.Duration
	// Dial goes through GHOST's egress (scope check); default net.Dialer.
	Dial func(network, addr string) (net.Conn, error)
}

// winrmCommand is the only command the runner sends.
const winrmCommand = "powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command -"

// Run implements Runner.
func (r WinRMRunner) Run(ctx context.Context, host string, script []byte) ([]byte, error) {
	if len(r.CACert) == 0 {
		return nil, errors.New("winrm: the server's CA certificate is required (no unverified HTTPS)")
	}
	if r.Cred.Username == "" || r.Cred.Password == "" {
		return nil, errors.New("winrm: a read-only account (user and password) is required")
	}
	port := r.Port
	if port == 0 {
		port = 5986
	}
	t := r.Timeout
	if t <= 0 {
		t = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	ep := winrm.NewEndpoint(host, port, true, false, r.CACert, nil, nil, t)
	params := winrm.NewParameters("PT120S", "en-US", 153600)
	dial := r.Dial
	if dial == nil {
		d := &net.Dialer{Timeout: 15 * time.Second}
		dial = d.Dial
	}
	params.Dial = dial
	params.TransportDecorator = func() winrm.Transporter { return winrm.NewClientNTLMWithDial(dial) }
	c, err := winrm.NewClientWithParameters(ep, r.Cred.Username, r.Cred.Password, params)
	if err != nil {
		return nil, fmt.Errorf("winrm: %w", err)
	}
	var out, errOut limitedBuffer
	code, err := c.RunWithContextWithInput(ctx, winrmCommand, &out, &errOut, bytes.NewReader(script))
	if err != nil {
		return nil, fmt.Errorf("winrm %s: %w", host, err)
	}
	if out.over {
		return nil, errors.New("winrm: collector output too large")
	}
	if code != 0 {
		return nil, fmt.Errorf("winrm %s: collector exited with %d: %s", host, code, bytes.TrimSpace(errOut.Bytes()))
	}
	return out.Bytes(), nil
}

// limitedBuffer keeps at most MaxOutput bytes and remembers an overflow.
type limitedBuffer struct {
	bytes.Buffer
	over bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > MaxOutput {
		b.over = true
		return len(p), nil
	}
	return b.Buffer.Write(p)
}

var _ io.Writer = (*limitedBuffer)(nil)
