// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build unix

package isolation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

const (
	// childEnv marks a process as an engine child. It is the only variable
	// the parent gives it.
	childEnv = "GHOST_ENGINE_CHILD"
	// childFD is the control socket, the only descriptor passed to the child.
	childFD = 3
)

// ChildFactory builds, inside the child, the engine named in a Registry.
// options are the non-secret settings the parent attached to the engine
// (Factory's options); dial is the engine's only way out: it asks the parent
// for connected sockets.
type ChildFactory func(options json.RawMessage, dial egress.Opener) (orchestrator.Engine, error)

// Registry lists the engines a child can run, by name.
type Registry map[string]ChildFactory

// MaybeRunChild must be called first thing in the main function (or
// TestMain) of every program the runner may re-execute. In an ordinary
// process it returns at once. In an engine child it runs the one execution it
// is given and exits: it never returns.
func MaybeRunChild(reg Registry) {
	if os.Getenv(childEnv) != "1" {
		return
	}
	os.Exit(runChild(reg))
}

func runChild(reg Registry) int {
	os.Clearenv()
	// The runner starts the child with no argument: anything else is not the
	// runner, and the process does nothing.
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "engine child: unexpected arguments")
		return 10
	}
	// No file can grow, no core can be dumped: in user-namespace mode the
	// child owns its (empty) root directory, and must not fill the disk.
	for _, r := range []int{syscall.RLIMIT_FSIZE, syscall.RLIMIT_CORE} {
		if err := syscall.Setrlimit(r, &syscall.Rlimit{}); err != nil {
			fmt.Fprintln(os.Stderr, "engine child: limits:", err)
			return 10
		}
	}
	ch, err := newChannel(os.NewFile(childFD, "control"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "control channel:", err)
		return 11
	}
	defer ch.close()

	var names []string
	if ifs, err := net.Interfaces(); err == nil {
		for _, i := range ifs {
			names = append(names, i.Name)
		}
	} else {
		names = []string{"unknown"} // fail closed: the parent refuses a non-"lo" name
	}
	// From here on, no socket but a unix one (seccomp, every thread): the
	// interfaces were listed above, the engine code only runs below.
	if err := confineSyscalls(); err != nil {
		fmt.Fprintln(os.Stderr, "engine child:", err)
		return 15
	}
	if err := ch.send(tHello, 0, helloBody{Proto: protoVersion, Interfaces: names}, nil); err != nil {
		return 12
	}
	f, _, err := ch.recv(false)
	if err != nil || f.T != tExec {
		return 13
	}
	var ex execBody
	if err := decode(f, &ex); err != nil {
		return 13
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rem := &remote{ch: ch, pending: map[uint64]chan reply{}, cancel: cancel}
	go rem.readLoop()

	var res orchestrator.Result
	var runErr error
	if mk, ok := reg[ex.Engine]; !ok {
		runErr = fmt.Errorf("engine %q is not available in the isolated process", ex.Engine)
	} else if eng, err := mk(ex.Options, rem); err != nil {
		runErr = err
	} else {
		// An authenticated technique's credential (resolved in the parent)
		// is applied to the engine here, just before Execute, and never
		// retained beyond this run. Engines that do not accept one ignore it.
		if ex.Auth != nil && ex.Auth.Name != "" {
			if a, ok := eng.(interface{ SetAuthHeader(name, value string) }); ok {
				a.SetAuthHeader(ex.Auth.Name, ex.Auth.Value)
			}
		}
		res, runErr = safeExecute(ctx, eng, ex.Token.token(), ex.Request)
	}
	body := resultBody{Summary: res.Summary, Evidence: res.Evidence}
	if runErr != nil {
		body = resultBody{Error: runErr.Error()}
	}
	if err := ch.send(tResult, 0, body, nil); err != nil {
		return 14
	}
	return 0
}

func safeExecute(ctx context.Context, eng orchestrator.Engine, tok model.ExecutionToken, req model.ActionRequest) (res orchestrator.Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			res, err = orchestrator.Result{}, fmt.Errorf("engine panic: %v", r)
		}
	}()
	return eng.Execute(ctx, tok, req)
}

// --- the proxy the engine dials through ----------------------------------

type reply struct {
	f     frame
	files []*os.File
}

// remote implements egress.Opener over the control channel.
type remote struct {
	ch     *channel
	cancel context.CancelFunc
	next   atomic.Uint64

	mu      sync.Mutex
	pending map[uint64]chan reply
	opened  bool
}

var _ egress.Opener = (*remote)(nil)

// readLoop delivers the parent's answers. Anything unexpected, or the loss of
// the parent, ends the child at once.
func (r *remote) readLoop() {
	for {
		f, files, err := r.ch.recv(true)
		if err != nil {
			r.cancel()
			os.Exit(20)
		}
		switch f.T {
		case tStop:
			closeFiles(files)
			r.cancel()
		case tOpened, tDialed, tFailed:
			if (f.T == tDialed) != (len(files) == 1) || len(files) > 1 {
				os.Exit(21)
			}
			r.mu.Lock()
			c, ok := r.pending[f.ID]
			delete(r.pending, f.ID)
			r.mu.Unlock()
			if !ok { // abandoned (cancelled) request: drop the socket
				closeFiles(files)
				continue
			}
			c <- reply{f, files}
		default:
			os.Exit(22)
		}
	}
}

func closeFiles(fs []*os.File) {
	for _, f := range fs {
		_ = f.Close()
	}
}

func (r *remote) call(ctx context.Context, t string, body any) (reply, error) {
	id := r.next.Add(1)
	c := make(chan reply, 1)
	r.mu.Lock()
	r.pending[id] = c
	r.mu.Unlock()
	if err := r.ch.send(t, id, body, nil); err != nil {
		r.mu.Lock()
		delete(r.pending, id)
		r.mu.Unlock()
		return reply{}, err
	}
	select {
	case rep := <-c:
		return rep, nil
	case <-ctx.Done():
		r.mu.Lock()
		_, still := r.pending[id]
		delete(r.pending, id)
		r.mu.Unlock()
		if still {
			_ = r.ch.send(tCancel, id, nil, nil)
		} else if rep, ok := <-c; ok { // answered meanwhile: do not leak the socket
			closeFiles(rep.files)
		}
		return reply{}, ctx.Err()
	}
}

// OpenDialer asks the parent to open the egress session. The token the
// engine passes is ignored: the parent holds the real one.
func (r *remote) OpenDialer(ctx context.Context, _ model.ExecutionToken) (egress.Dialer, error) {
	r.mu.Lock()
	if r.opened {
		r.mu.Unlock()
		return nil, egress.ErrTokenReused
	}
	r.opened = true
	r.mu.Unlock()
	rep, err := r.call(ctx, tOpen, nil)
	if err != nil {
		return nil, err
	}
	if rep.f.T == tFailed {
		return nil, failure(rep.f)
	}
	return &remoteDialer{r: r}, nil
}

type remoteDialer struct{ r *remote }

func (d *remoteDialer) Close() { _ = d.r.ch.send(tClose, 0, nil, nil) }

// DialContext asks the parent to connect; the parent answers with a connected
// socket. The child opens no socket of its own.
func (d *remoteDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	rep, err := d.r.call(ctx, tDial, dialBody{Network: network, Address: address})
	if err != nil {
		return nil, err
	}
	if rep.f.T == tFailed {
		return nil, failure(rep.f)
	}
	file := rep.files[0]
	conn, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		return nil, err
	}
	switch network {
	case "udp", "udp4", "udp6": // the parent relays the datagrams (B49)
		return &datagramConn{Conn: conn}, nil
	}
	return conn, nil
}

// datagramConn is the engine's view of a relayed UDP socket: the parent
// prefixes each datagram it delivers with one byte (egress.DatagramData or
// egress.DatagramRefused, the ICMP "port unreachable").
type datagramConn struct {
	net.Conn
	buf []byte
}

func (c *datagramConn) Read(b []byte) (int, error) {
	if len(c.buf) < len(b)+1 {
		c.buf = make([]byte, len(b)+1)
	}
	n, err := c.Conn.Read(c.buf[:len(b)+1])
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, io.EOF
	}
	if c.buf[0] == egress.DatagramRefused {
		return 0, &net.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("recvfrom", syscall.ECONNREFUSED)}
	}
	return copy(b, c.buf[1:n]), nil
}

func (c *datagramConn) Write(b []byte) (int, error) {
	if len(b) > 65535 {
		return 0, errors.New("datagram too large")
	}
	msg := make([]byte, len(b)+1) // egress.DatagramData, then the payload
	copy(msg[1:], b)
	if _, err := c.Conn.Write(msg); err != nil {
		return 0, err
	}
	return len(b), nil
}

// failure rebuilds the egress error the engines test with errors.Is.
func failure(f frame) error {
	var b failedBody
	if err := decode(f, &b); err != nil {
		return err
	}
	var base error
	switch b.Code {
	case cDenied:
		base = egress.ErrDenied
	case cTokenInvalid:
		base = egress.ErrTokenInvalid
	case cTokenReused:
		base = egress.ErrTokenReused
	case cSessionEnded:
		base = egress.ErrSessionEnded
	case cRate:
		base = egress.ErrRateExceeded
	case cCanceled:
		base = context.Canceled
	case cDeadline:
		base = context.DeadlineExceeded
	case cRefused:
		base = os.NewSyscallError("connect", syscall.ECONNREFUSED)
	case cUnreachable:
		base = os.NewSyscallError("connect", syscall.EHOSTUNREACH)
	}
	return &remoteError{msg: b.Message, base: base}
}

type remoteError struct {
	msg  string
	base error
}

func (e *remoteError) Error() string { return e.msg }
func (e *remoteError) Unwrap() error { return e.base }
