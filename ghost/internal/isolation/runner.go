// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build unix

package isolation

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

const actor = "ghost.isolation"

// Config configures the engine runner.
type Config struct {
	// AllowDegraded lets an engine run in a child process WITHOUT network
	// isolation when the kernel refuses to create a network namespace. It is
	// the documented development/test fallback (ISOLATION.md §6): the
	// execution is journaled as "isolation.degraded", it is never an
	// isolation, and a production assembly leaves it false, in which case the
	// execution is refused (fail closed).
	AllowDegraded bool
	// Executable is the program re-executed as the child; it must call
	// MaybeRunChild first thing. Default: the running executable.
	Executable string
	// MaxDials bounds the dials in flight of one execution (default 256).
	// A child exceeding it is treated as faulty and killed.
	MaxDials int
	// HelloTimeout bounds the child's start (default 10 s).
	HelloTimeout time.Duration
	// StopGrace is how long an interrupted child may take to answer before
	// it is killed (default 250 ms; the kill switch must act within 1 s).
	StopGrace time.Duration
	// DialTimeout bounds one connection made for the child (default 30 s).
	DialTimeout time.Duration

	// modes is a test seam: the isolation modes tried (default defaultModes).
	modes []string
}

func (c Config) withDefaults() Config {
	if c.MaxDials <= 0 {
		c.MaxDials = 256
	}
	if c.HelloTimeout <= 0 {
		c.HelloTimeout = 10 * time.Second
	}
	if c.StopGrace <= 0 {
		c.StopGrace = 250 * time.Millisecond
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = 30 * time.Second
	}
	if c.modes == nil {
		c.modes = defaultModes
	}
	return c
}

// ErrNotIsolated: the engine could not be isolated and the policy forbids
// running it otherwise.
var ErrNotIsolated = errors.New("isolation: engine cannot be isolated, execution refused")

// Factory returns an engine factory (app.EngineFactory-compatible) that runs
// inner's Execute in an isolated child process. inner builds the engine the
// parent keeps for Describe and Plan only; it is built WITHOUT an egress
// controller (a nil one), so that nothing in the parent can dial with it.
// options is handed, as is, to the child's factory (ChildFactory): engine
// settings that are not secrets.
func Factory(inner func(*egress.Controller) orchestrator.Engine, options json.RawMessage, cfg Config) func(*egress.Controller) orchestrator.Engine {
	cfg = cfg.withDefaults()
	return func(ctl *egress.Controller) orchestrator.Engine {
		return &Engine{inner: inner(nil), ctl: ctl, cfg: cfg, options: options}
	}
}

// Engine is an orchestrator.Engine whose Execute runs in a child process.
// Describe and Plan, which execute nothing and touch no network, run in the
// host process.
type Engine struct {
	inner   orchestrator.Engine
	ctl     *egress.Controller
	cfg     Config
	options json.RawMessage
	// cred, when set, resolves one credential header for a request in the
	// parent (credential broker). The resolved header crosses to the child on
	// the exec frame (L5 preproduction). nil: no authenticated technique.
	cred func(model.ActionRequest) (name, value string, ok bool)

	mode atomic.Value // string: the mode that worked last, tried first
}

var _ orchestrator.Engine = (*Engine)(nil)

func (e *Engine) Describe() orchestrator.Description { return e.inner.Describe() }

func (e *Engine) Plan(ctx context.Context, obj orchestrator.Objective) ([]model.ActionRequest, error) {
	return e.inner.Plan(ctx, obj)
}

// CheckRequest relays the engine's parameter check (orchestrator.
// RequestChecker): it reads the request only, so it runs in the host process
// like Plan.
func (e *Engine) CheckRequest(req model.ActionRequest) error {
	if rc, ok := e.inner.(orchestrator.RequestChecker); ok {
		return rc.CheckRequest(req)
	}
	return nil
}

// CompleteRequest relays the engine's completion of derived parameters
// (orchestrator.RequestCompleter, C12): it reads the request only, so it
// runs in the host process like Plan. Without this relay, an isolated
// engine's requests were never completed (found by the laboratory).
func (e *Engine) CompleteRequest(req model.ActionRequest) model.ActionRequest {
	if rc, ok := e.inner.(orchestrator.RequestCompleter); ok {
		return rc.CompleteRequest(req)
	}
	return req
}

// SetWitnessFunc forwards an out-of-band witness minter to the inner engine
// when it accepts one. Plan runs in the host process on the inner engine, so
// the minter set here is the one that places the witness; the child that
// executes never holds it.
func (e *Engine) SetWitnessFunc(f func(mandateID, requestID string) (host string, err error)) {
	if s, ok := e.inner.(interface {
		SetWitnessFunc(func(mandateID, requestID string) (host string, err error))
	}); ok {
		s.SetWitnessFunc(f)
	}
}

// SetCredentialResolver installs the parent-side resolver for an authenticated
// technique. It is called in the host process; the resolved header crosses to
// the isolated child on the exec frame and is applied to the child's request.
// The resolver must itself enforce that a credential is produced only for an
// authorized, declared asset (the broker's scope); isolation only relays it.
func (e *Engine) SetCredentialResolver(f func(req model.ActionRequest) (name, value string, ok bool)) {
	e.cred = f
}

// Execute starts an isolated child, relays its connection requests through
// the egress controller, and returns its result. The parent keeps the token,
// the keys and the ledger; the child gets the request, the token's scope
// without its signature, and connected sockets.
func (e *Engine) Execute(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	if e.ctl == nil {
		return orchestrator.Result{}, errors.New("isolation: no egress controller: execution refused")
	}
	x := &execution{e: e, tok: tok, req: req, name: e.inner.Describe().Name}
	return x.run(ctx)
}

// execution is one isolated run.
type execution struct {
	e    *Engine
	tok  model.ExecutionToken
	req  model.ActionRequest
	name string

	cmd    *exec.Cmd
	stderr *limitBuffer
	ch     *channel
	mode   string
	root   string        // the child's (empty) root directory
	exited chan struct{} // closed when the child has been reaped

	killOnce   sync.Once
	killReason atomic.Value // string

	mu      sync.Mutex
	sess    *egress.Session
	opened  bool
	dials   map[uint64]context.CancelFunc
	closed  bool           // the child said it will dial no more
	dialing sync.WaitGroup // the dials in progress
	done    chan struct{}
	ctx     context.Context
}

func (x *execution) journal(ctx context.Context, kind string, data map[string]string) error {
	return x.e.ctl.Journal(ctx, audit.Event{
		Actor: actor, Kind: kind, MandateID: x.req.MandateID, RequestID: x.req.ID, Data: data,
	})
}

func (x *execution) run(ctx context.Context) (orchestrator.Result, error) {
	// The execution never outlives its token.
	if !x.tok.ExpiresAt.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, x.tok.ExpiresAt)
		defer cancel()
	}
	x.ctx, x.done = ctx, make(chan struct{})
	defer close(x.done)
	x.dials = map[uint64]context.CancelFunc{}

	if err := x.launch(ctx); err != nil {
		jerr := x.journal(context.WithoutCancel(ctx), "isolation.refused", map[string]string{
			"engine": clean(x.name), "reason": clean(err.Error()),
		})
		return orchestrator.Result{}, errors.Join(err, jerr)
	}
	defer x.cleanup()

	data := map[string]string{
		"engine": clean(x.name), "mode": x.mode, "isolated": strconv.FormatBool(isolatedMode(x.mode)),
		"pid": strconv.Itoa(x.cmd.Process.Pid),
	}
	kind := "isolation.engine.started"
	if !isolatedMode(x.mode) {
		kind = "isolation.degraded"
		data["warning"] = "engine process has NO network isolation (development fallback)"
	}
	// Journal first: if it cannot be recorded, the engine does not run.
	if err := x.journal(ctx, kind, data); err != nil {
		return orchestrator.Result{}, fmt.Errorf("isolation: journaling: %w", err)
	}

	if err := x.handshake(); err != nil {
		return orchestrator.Result{}, err
	}
	out := make(chan outcome, 1)
	go x.serve(out)

	var res outcome
	select {
	case res = <-out:
	case <-ctx.Done():
		_ = x.ch.send(tStop, 0, nil, nil)
		t := time.NewTimer(x.e.cfg.StopGrace)
		select {
		case res = <-out:
			t.Stop()
		case <-t.C:
			x.kill("interrupted")
			res = outcome{err: fmt.Errorf("isolation: execution interrupted: %w", context.Cause(ctx))}
		}
	}
	status := "completed"
	if res.err != nil {
		status = "failed"
	}
	x.kill("execution over")
	x.release()
	_ = x.journal(context.WithoutCancel(ctx), "isolation.engine.exited", map[string]string{
		"engine": clean(x.name), "status": status,
	})
	return res.res, res.err
}

type outcome struct {
	res orchestrator.Result
	err error
}

// launch starts the child, in the first isolation mode the kernel grants,
// and checks that it really is isolated. It returns an error, with nothing
// left running, when it cannot.
func (x *execution) launch(ctx context.Context) error {
	exe := x.e.cfg.Executable
	if exe == "" {
		var err error
		if exe, err = os.Executable(); err != nil {
			return fmt.Errorf("%w: cannot locate the engine executable: %v", ErrNotIsolated, err)
		}
	}
	modes := slicesClone(x.e.cfg.modes)
	if last, _ := x.e.mode.Load().(string); last != "" {
		modes = append([]string{last}, removeString(modes, last)...)
	}
	if x.e.cfg.AllowDegraded {
		modes = append(modes, modeNone)
	}
	if len(modes) == 0 {
		return fmt.Errorf("%w: no isolation mode available on this platform", ErrNotIsolated)
	}
	var tried []string
	for _, mode := range modes {
		err := x.start(exe, mode)
		if err == nil {
			x.e.mode.Store(mode)
			return nil
		}
		tried = append(tried, fmt.Sprintf("%s: %v", mode, err))
	}
	return fmt.Errorf("%w: %s", ErrNotIsolated, strings.Join(tried, "; "))
}

var errNotIsolatedChild = errors.New("child shares the host network namespace")

func (x *execution) start(exe, mode string) (err error) {
	// The child's root: an empty directory (plus a copy of the program for
	// the isolated modes, which cannot reach the host's file system).
	root, err := os.MkdirTemp("", "ghost-engine-")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(root)
		}
	}()
	path := exe
	if isolatedMode(mode) {
		if !isStatic(exe) {
			return errors.New("the engine program is dynamically linked and cannot run in an empty root (build it with CGO_ENABLED=0)")
		}
		if err := os.Chmod(root, 0o755); err != nil { // #nosec G302 -- an empty directory the unprivileged child must traverse
			return err
		}
		if err := installProgram(exe, filepath.Join(root, "engine")); err != nil {
			return err
		}
		path = "/engine" // resolved inside the child's root
	}
	attr, err := sysProcAttr(mode, root)
	if err != nil {
		return err
	}
	pr, cw, err := socketPair()
	if err != nil {
		return err
	}
	stderr := &limitBuffer{max: 4096}
	cmd := exec.Command(path) // #nosec G204 -- the engine program itself, no argument
	cmd.Path = path
	cmd.Env = []string{childEnv + "=1"} // nothing else: no secret can leak by environment
	if !isolatedMode(mode) {
		cmd.Dir = "/"
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, stderr
	// Once the child is dead, its standard error is drained for at most this
	// long: Wait can never hang on a descriptor something else still holds.
	cmd.WaitDelay = time.Second
	cmd.ExtraFiles = []*os.File{cw} // descriptor 3
	cmd.SysProcAttr = attr
	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = cw.Close()
		return err
	}
	_ = cw.Close()
	abort := func(err error) error {
		killGroup(cmd.Process.Pid)
		_ = cmd.Wait()
		_ = pr.Close()
		return err
	}
	if isolatedMode(mode) {
		if err := confined(cmd.Process.Pid, root); err != nil {
			// Started, but not as isolated as asked: never run, never retry
			// as if it were a transient failure.
			return abort(fmt.Errorf("%w: %v", errNotIsolatedChild, err))
		}
	}
	ch, err := newChannel(pr)
	if err != nil {
		return abort(err)
	}
	x.root = root
	x.cmd, x.stderr, x.ch, x.mode = cmd, stderr, ch, mode
	x.exited = make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(x.exited)
	}()
	return nil
}

// isStatic reports whether exe is a statically linked ELF program: it needs
// no interpreter or library, so it can run in an empty root.
func isStatic(exe string) bool {
	f, err := elf.Open(exe)
	if err != nil {
		return false
	}
	defer f.Close()
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			return false
		}
	}
	return true
}

// installProgram puts a private, read-only copy of the program in the
// child's root. Never a hard link: in user-namespace mode the child runs
// under the parent's user id, owns the file it sees, and could change the
// mode (or, on a kernel that allows it, the content) of the host's program.
func installProgram(src, dst string) error {
	in, err := os.Open(src) // #nosec G304 -- the engine program chosen by the assembly
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o555) // #nosec G302 G304 -- the child must execute it; dst is in the root this runner just created
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// handshake reads the child's hello and, for an isolated mode, checks again
// from the inside that the child sees no network interface but the loopback
// (defence in depth: the namespace itself was checked from the outside).
func (x *execution) handshake() error {
	_ = x.ch.c.SetReadDeadline(time.Now().Add(x.e.cfg.HelloTimeout))
	f, _, err := x.ch.recv(false)
	_ = x.ch.c.SetReadDeadline(time.Time{})
	if err != nil {
		return x.fail(fmt.Errorf("isolation: no hello from the engine process: %w", err))
	}
	var h helloBody
	if f.T != tHello || decode(f, &h) != nil || h.Proto != protoVersion {
		return x.fail(errors.New("isolation: bad hello from the engine process"))
	}
	if isolatedMode(x.mode) {
		for _, n := range h.Interfaces {
			if n != "lo" {
				return x.fail(fmt.Errorf("isolation: engine process sees network interface %q", clean(n)))
			}
		}
	}
	body := execBody{Engine: x.name, Options: x.e.options, Request: x.req, Token: viewOf(x.tok)}
	if x.e.cred != nil {
		if name, value, ok := x.e.cred(x.req); ok && name != "" && value != "" {
			body.Auth = &authHeader{Name: name, Value: value}
		}
	}
	if err := x.ch.send(tExec, 0, body, nil); err != nil {
		return x.fail(fmt.Errorf("isolation: sending the request: %w", err))
	}
	return nil
}

func (x *execution) fail(err error) error {
	x.kill(err.Error())
	return err
}

func (x *execution) kill(reason string) {
	x.killOnce.Do(func() {
		x.killReason.Store(reason)
		if x.cmd != nil && x.cmd.Process != nil {
			killGroup(x.cmd.Process.Pid)
		}
	})
}

// release ends what the execution holds, in order: the child (and with it
// every socket handed over) is dead and reaped, the dials in progress are
// over, then the egress session is closed. The session therefore outlives
// the child: as long as the child lives, the end of the session (kill
// switch, expiry, mandate stopped) kills it. Idempotent.
func (x *execution) release() {
	x.kill("execution over")
	<-x.exited
	x.mu.Lock()
	x.closed = true // no session, no dial from now on (Add never races Wait)
	for _, c := range x.dials {
		c()
	}
	x.mu.Unlock()
	x.dialing.Wait()
	x.mu.Lock()
	sess := x.sess
	x.mu.Unlock()
	if sess != nil {
		sess.Close()
	}
}

func (x *execution) cleanup() {
	x.release()
	x.ch.close()
	_ = os.RemoveAll(x.root)
}

// violation ends the execution on a protocol error.
func (x *execution) violation(err error) {
	x.kill("protocol violation: " + err.Error())
}

// serve reads the child's frames until its result, an error or its end.
func (x *execution) serve(out chan<- outcome) {
	send := func(o outcome) { out <- o }
	for {
		f, _, err := x.ch.recv(false)
		if err != nil {
			reason, _ := x.killReason.Load().(string)
			msg := fmt.Sprintf("isolation: engine process ended without a result (%v)", err)
			if reason != "" {
				msg += ": " + reason
			}
			if s := strings.TrimSpace(x.stderr.String()); s != "" {
				msg += ": " + s
			}
			send(outcome{err: errors.New(clean(msg))})
			return
		}
		switch f.T {
		case tOpen:
			if err := x.onOpen(f); err != nil {
				x.violation(err)
			}
		case tDial:
			if err := x.onDial(f); err != nil {
				x.violation(err)
			}
		case tCancel:
			x.mu.Lock()
			if c, ok := x.dials[f.ID]; ok {
				c()
			}
			x.mu.Unlock()
		case tClose:
			// The child is done dialing. The session is NOT closed here:
			// the child still holds the sockets it was handed, and only the
			// session's end (kill switch, expiry) can make the parent kill
			// it. It is closed once the child is dead (release).
			x.mu.Lock()
			x.closed = true
			x.mu.Unlock()
		case tResult:
			var r resultBody
			if err := decode(f, &r); err != nil {
				x.violation(err)
				send(outcome{err: err})
				return
			}
			if r.Error != "" {
				send(outcome{err: errors.New(clean(r.Error))})
				return
			}
			send(outcome{res: orchestrator.Result{Summary: r.Summary, Evidence: r.Evidence}})
			return
		default:
			x.violation(fmt.Errorf("unexpected %q frame", clean(f.T)))
		}
	}
}

func (x *execution) onOpen(f frame) error {
	x.mu.Lock()
	if x.opened || x.closed {
		x.mu.Unlock()
		return errors.New("session opened twice, or after the end")
	}
	x.opened = true
	x.mu.Unlock()
	sess, err := x.e.ctl.Open(x.ctx, x.tok)
	if err != nil {
		return x.answerFailed(f.ID, err)
	}
	x.mu.Lock()
	if x.closed { // released meanwhile: nobody else will close it
		x.mu.Unlock()
		sess.Close()
		return errors.New("session opened after the end of the execution")
	}
	x.sess = sess
	x.mu.Unlock()
	// The sockets handed over are out of the session's reach: when it ends
	// (kill switch, expiry, mandate stopped) the process holding them dies.
	go func() {
		select {
		case <-sess.Done():
			x.kill("egress session ended")
		case <-x.done:
		}
	}()
	return x.ch.send(tOpened, f.ID, nil, nil)
}

func (x *execution) onDial(f frame) error {
	var d dialBody
	if err := decode(f, &d); err != nil {
		return err
	}
	x.mu.Lock()
	sess := x.sess
	_, dup := x.dials[f.ID]
	if sess == nil || x.closed || f.ID == 0 || dup || len(x.dials) >= x.e.cfg.MaxDials {
		x.mu.Unlock()
		return errors.New("dial refused: no session, session closed, bad id or too many in flight")
	}
	dctx, cancel := context.WithTimeout(x.ctx, x.e.cfg.DialTimeout)
	x.dials[f.ID] = cancel
	x.dialing.Add(1)
	x.mu.Unlock()

	go func() {
		defer x.dialing.Done()
		defer func() {
			cancel()
			x.mu.Lock()
			delete(x.dials, f.ID)
			x.mu.Unlock()
		}()
		var file *os.File
		var err error
		switch d.Network {
		case "udp", "udp4", "udp6":
			// The parent keeps the UDP socket and meters each datagram (B49).
			file, err = sess.DialDatagramRelay(dctx, d.Network, d.Address)
		default:
			file, err = sess.DialHandoff(dctx, d.Network, d.Address)
		}
		if err != nil {
			if e := x.answerFailed(f.ID, err); e != nil {
				x.violation(e)
			}
			return
		}
		err = x.ch.send(tDialed, f.ID, nil, file)
		_ = file.Close() // the parent keeps nothing
		if err != nil {
			x.violation(err)
		}
	}()
	return nil
}

func (x *execution) answerFailed(id uint64, cause error) error {
	code := cOther
	switch {
	case errors.Is(cause, egress.ErrDenied):
		code = cDenied
	case errors.Is(cause, egress.ErrTokenInvalid):
		code = cTokenInvalid
	case errors.Is(cause, egress.ErrTokenReused):
		code = cTokenReused
	case errors.Is(cause, egress.ErrSessionEnded):
		code = cSessionEnded
	case errors.Is(cause, egress.ErrRateExceeded):
		code = cRate
	case errors.Is(cause, context.DeadlineExceeded):
		code = cDeadline
	case errors.Is(cause, context.Canceled):
		code = cCanceled
	case errors.Is(cause, syscall.ECONNREFUSED):
		code = cRefused
	case errors.Is(cause, syscall.EHOSTUNREACH), errors.Is(cause, syscall.ENETUNREACH):
		code = cUnreachable
	}
	return x.ch.send(tFailed, id, failedBody{Code: code, Message: clean(cause.Error())}, nil)
}

// --- helpers --------------------------------------------------------------

// limitBuffer keeps the first max bytes written to it.
type limitBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *limitBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := b.max - b.buf.Len(); room > 0 {
		b.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func (b *limitBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// clean makes a string safe for the ledger: valid UTF-8, at most 256 bytes.
func clean(v string) string {
	const max = 256
	if len(v) > 4*max {
		v = v[:4*max]
	}
	v = strings.ToValidUTF8(v, "�")
	if len(v) <= max {
		return v
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(v[cut]) {
		cut--
	}
	return v[:cut] + "…"
}

func slicesClone(s []string) []string { return append([]string(nil), s...) }

func removeString(s []string, v string) []string {
	var out []string
	for _, x := range s {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}
