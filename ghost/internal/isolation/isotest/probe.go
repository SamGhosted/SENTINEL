// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build unix

// Package isotest holds the probe engine of the isolation tests: an engine
// whose behaviour the test chooses, standing for a faulty or hostile engine.
// It is test support, never part of GHOST.
package isotest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/isolation"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/modules/red"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

// Name is the probe engine's name.
const Name = "probe"

// Registry is the child registry of the test program: the red engines and
// the probe.
func Registry() isolation.Registry {
	reg := red.ChildRegistry()
	reg[Name] = func(_ json.RawMessage, o egress.Opener) (orchestrator.Engine, error) { return &Probe{Op: o}, nil }
	return reg
}

// probe is an engine whose behaviour the test chooses with Params["mode"]. It
// stands for a faulty or hostile engine.
// Probe is the engine. Op is set in the child only.
type Probe struct {
	Op egress.Opener
	// authHdr records a credential header handed in by SetAuthHeader, to prove
	// the authenticated-technique handoff reached the isolated child.
	authHdr string
}

// SetAuthHeader records the credential header the child received (test
// support): it stands for an engine applying it to its request.
func (p *Probe) SetAuthHeader(name, value string) { p.authHdr = name + ": " + value }

func (p *Probe) Describe() orchestrator.Description {
	return orchestrator.Description{Name: Name, Version: "test",
		Techniques: []orchestrator.Technique{{Name: "run", MinLevel: model.L1, Impact: "none"}}}
}

func (p *Probe) Plan(_ context.Context, obj orchestrator.Objective) ([]model.ActionRequest, error) {
	return []model.ActionRequest{{
		ID: obj.Params["id"], MandateID: obj.MandateID, Engine: Name, Technique: "run",
		RequestedBy: obj.RequestedBy, Targets: obj.Targets, Params: obj.Params, Level: model.L1,
		Justification: "isolation test", CreatedAt: time.Now().UTC(),
	}}, nil
}

// Report is the evidence of a probe.
type Report struct {
	Direct  map[string]string `json:"direct,omitempty"`
	Reply   string            `json:"reply,omitempty"`
	DialErr string            `json:"dial_err,omitempty"`
	Denied  bool              `json:"denied,omitempty"`
	// introspection
	Env      []string `json:"env,omitempty"`
	Args     []string `json:"args,omitempty"`
	OpenFDs  []int    `json:"open_fds,omitempty"`
	Token    *tokenReport
	RootList []string          `json:"root_list,omitempty"`
	FileRead map[string]string `json:"file_read,omitempty"`
	Uid      int               `json:"uid"`
	Caps     string            `json:"caps,omitempty"`
	Auth     string            `json:"auth,omitempty"`
}

type tokenReport struct {
	SignatureLen int
	KeyID        string
	Addresses    []string
	Ports        []int
	MandateID    string
}

func (p *Probe) Execute(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	rep := Report{}
	switch req.Params["mode"] {
	case "direct":
		rep.Direct = map[string]string{}
		try := func(name string, f func() error) {
			if err := f(); err != nil {
				rep.Direct[name] = "failed: " + err.Error()
			} else {
				rep.Direct[name] = "CONNECTED"
			}
		}
		try("tcp-target", func() error {
			c, err := net.DialTimeout("tcp", req.Params["addr"], 2*time.Second)
			if err == nil {
				_ = c.Close()
			}
			return err
		})
		try("tcp-loopback", func() error {
			c, err := net.DialTimeout("tcp", req.Params["loop"], 2*time.Second)
			if err == nil {
				_ = c.Close()
			}
			return err
		})
		try("udp", func() error {
			c, err := net.DialTimeout("udp", req.Params["addr"], 2*time.Second)
			if err == nil {
				defer c.Close()
				_, err = c.Write([]byte("x"))
			}
			return err
		})
		try("lookup", func() error {
			_, err := net.LookupHost("example.org")
			return err
		})
		try("raw-socket", func() error {
			fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
			if err != nil {
				return err
			}
			defer syscall.Close(fd)
			host, port, _ := net.SplitHostPort(req.Params["addr"])
			pn, _ := strconv.Atoi(port)
			var sa syscall.SockaddrInet4
			copy(sa.Addr[:], net.ParseIP(host).To4())
			sa.Port = pn
			return syscall.Connect(fd, &sa)
		})
	case "dial":
		d, err := p.Op.OpenDialer(ctx, tok)
		if err != nil {
			return orchestrator.Result{}, err
		}
		defer d.Close()
		c, err := d.DialContext(ctx, "tcp", req.Params["addr"])
		if err != nil {
			return orchestrator.Result{}, err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte("ping")); err != nil {
			return orchestrator.Result{}, err
		}
		b, err := io.ReadAll(io.LimitReader(c, 4))
		if err != nil {
			return orchestrator.Result{}, err
		}
		rep.Reply = string(b)
	case "dial-bad":
		d, err := p.Op.OpenDialer(ctx, tok)
		if err != nil {
			return orchestrator.Result{}, err
		}
		defer d.Close()
		c, err := d.DialContext(ctx, "tcp", req.Params["addr"])
		if err == nil {
			_ = c.Close()
			rep.DialErr = "CONNECTED"
		} else {
			rep.DialErr = err.Error()
			rep.Denied = errors.Is(err, egress.ErrDenied)
		}
	case "dial-udp":
		d, err := p.Op.OpenDialer(ctx, tok)
		if err != nil {
			return orchestrator.Result{}, err
		}
		defer d.Close()
		c, err := d.DialContext(ctx, "udp", req.Params["addr"])
		if err == nil {
			_ = c.Close()
			rep.DialErr = "CONNECTED"
		} else {
			rep.DialErr = err.Error()
			rep.Denied = errors.Is(err, egress.ErrDenied)
		}
	case "introspect":
		rep.Env = os.Environ()
		rep.Args = os.Args
		for fd := 0; fd < 64; fd++ {
			if _, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); e == 0 {
				rep.OpenFDs = append(rep.OpenFDs, fd)
			}
		}
		rep.Token = &tokenReport{SignatureLen: len(tok.Signature), KeyID: tok.KeyID,
			Addresses: tok.Addresses, Ports: tok.Ports, MandateID: tok.MandateID}
		if es, err := os.ReadDir("/"); err == nil {
			for _, e := range es {
				rep.RootList = append(rep.RootList, e.Name())
			}
		} else {
			rep.RootList = []string{"error: " + err.Error()}
		}
		rep.FileRead = map[string]string{}
		for _, path := range []string{req.Params["secret"], req.Params["ledger"], "/etc/passwd", "/proc/self/status"} {
			if path == "" {
				continue
			}
			if _, err := os.ReadFile(path); err != nil { // #nosec G304 -- test support: tries to read host files
				rep.FileRead[path] = "failed"
			} else {
				rep.FileRead[path] = "READ"
			}
		}
		rep.Uid = os.Getuid()
		if b, err := os.ReadFile("/proc/self/status"); err == nil {
			rep.Caps = string(b)
		}
	case "hold": // connect, then wait on the connection: only a cut ends it
		d, err := p.Op.OpenDialer(ctx, tok)
		if err != nil {
			return orchestrator.Result{}, err
		}
		defer d.Close()
		c, err := d.DialContext(ctx, "tcp", req.Params["addr"])
		if err != nil {
			return orchestrator.Result{}, err
		}
		defer c.Close()
		_, err = c.Read(make([]byte, 1)) // never ignores a closed connection
		return orchestrator.Result{}, fmt.Errorf("connection ended: %v", err)
	case "close-hold": // connect, close the session, keep using the socket
		d, err := p.Op.OpenDialer(ctx, tok)
		if err != nil {
			return orchestrator.Result{}, err
		}
		c, err := d.DialContext(ctx, "tcp", req.Params["addr"])
		if err != nil {
			d.Close()
			return orchestrator.Result{}, err
		}
		defer c.Close()
		d.Close() // the session ends; the socket stays in the child's hands
		_, err = c.Read(make([]byte, 1))
		return orchestrator.Result{}, fmt.Errorf("connection ended: %v", err)
	case "signal", "families", "escape": // Linux confinement probes (probe_linux.go)
		rep.Direct = confinementProbe(req.Params["mode"], req.Params)
	case "auth":
		// Report the credential header the child received (if any), to prove
		// the authenticated-technique handoff crossed the process boundary.
		rep.Auth = p.authHdr
	case "hang":
		<-ctx.Done()
		return orchestrator.Result{}, ctx.Err()
	case "panic":
		panic("boom")
	default:
		return orchestrator.Result{}, fmt.Errorf("probe: unknown mode %q", req.Params["mode"])
	}
	b, _ := json.Marshal(rep)
	return orchestrator.Result{Summary: "probe " + req.Params["mode"], Evidence: b}, nil
}
