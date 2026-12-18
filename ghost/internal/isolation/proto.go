// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build unix

package isolation

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// The parent <-> child protocol (docs/ghost/ISOLATION.md §4).
//
// One AF_UNIX stream socket, framed: a 4-byte big-endian length, then one
// JSON object {"t": type, "id": n, "b": body}. Every frame is bounded, typed
// and decoded strictly (unknown fields refused); a frame that is too large,
// malformed, of an unknown type, unexpected at that point, or that carries a
// descriptor it should not, ends the execution: the child is killed
// (fail closed). The only descriptor that ever travels is a connected TCP
// socket, parent -> child, attached to a "dialed" frame (SCM_RIGHTS).
//
// Nothing sensitive travels, with one bounded exception: the child gets the
// request, the scope of the token (without its signature or key id) and
// sockets; it sends back its result. It never gets a signing key, the raw
// token or the ledger. For an authenticated technique (decision: credential
// resolved in the parent crosses to the isolated child, L5 preproduction,
// witness-vs-witness), one resolved credential header may travel on the exec
// frame; it is applied to the request and never retained, logged or echoed.

const protoVersion = 1

// Frame types.
const (
	// child -> parent
	tHello  = "hello"  // first frame: protocol version and the interfaces the child sees
	tOpen   = "open"   // open the egress session (once)
	tDial   = "dial"   // connect somewhere through the session
	tCancel = "cancel" // abandon an in-flight dial
	tClose  = "close"  // close the egress session
	tResult = "result" // the engine returned
	// parent -> child
	tExec   = "exec"   // first frame: what to run
	tOpened = "opened" // answer to open
	tDialed = "dialed" // answer to dial, with the socket
	tFailed = "failed" // negative answer to open or dial
	tStop   = "stop"   // the execution is being interrupted
)

const (
	// maxFrame bounds a frame carrying a result (evidence); maxSmall every
	// other one, in both directions.
	maxFrame = 32 << 20
	maxSmall = 1 << 20
	// ioTimeout bounds one blocking write to the peer.
	ioTimeout = 10 * time.Second
)

type frame struct {
	T    string          `json:"t"`
	ID   uint64          `json:"id,omitempty"`
	Body json.RawMessage `json:"b,omitempty"`
}

// --- bodies ---------------------------------------------------------------

type helloBody struct {
	Proto      int      `json:"proto"`
	Interfaces []string `json:"interfaces"` // network interfaces visible to the child
}

// tokenView is the token as the child sees it: the scope the engine reads,
// never the signature or the key id. The parent keeps the real token.
type tokenView struct {
	RequestID     string    `json:"request_id"`
	RequestDigest [32]byte  `json:"request_digest"`
	MandateID     string    `json:"mandate_id"`
	Addresses     []string  `json:"addresses"`
	Ports         []int     `json:"ports"`
	Protocols     []string  `json:"protocols"`
	MaxRate       int       `json:"max_rate"`
	IssuedAt      time.Time `json:"issued_at"`
	ExpiresAt     time.Time `json:"expires_at"`
}

func viewOf(t model.ExecutionToken) tokenView {
	return tokenView{
		RequestID: t.RequestID, RequestDigest: t.RequestDigest, MandateID: t.MandateID,
		Addresses: t.Addresses, Ports: t.Ports, Protocols: t.Protocols, MaxRate: t.MaxRate,
		IssuedAt: t.IssuedAt, ExpiresAt: t.ExpiresAt,
	}
}

func (v tokenView) token() model.ExecutionToken {
	return model.ExecutionToken{
		RequestID: v.RequestID, RequestDigest: v.RequestDigest, MandateID: v.MandateID,
		Addresses: v.Addresses, Ports: v.Ports, Protocols: v.Protocols, MaxRate: v.MaxRate,
		IssuedAt: v.IssuedAt, ExpiresAt: v.ExpiresAt,
		// KeyID and Signature stay empty on purpose.
	}
}

type execBody struct {
	Engine  string              `json:"engine"`
	Options json.RawMessage     `json:"options,omitempty"`
	Request model.ActionRequest `json:"request"`
	Token   tokenView           `json:"token"`
	// Auth, when set, is one resolved credential header the child applies to
	// its request for an authenticated technique (L5 preproduction). It is
	// resolved in the parent (credential broker) and never part of the
	// journaled/digested Request. The child applies it and never retains it.
	Auth *authHeader `json:"auth,omitempty"`
}

// authHeader is a resolved credential as an HTTP header, computed parent-side.
type authHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type dialBody struct {
	Network string `json:"network"`
	Address string `json:"address"`
}

// Error codes of a failed answer; the child maps them back to the egress
// errors the engines test with errors.Is.
const (
	cDenied       = "denied"
	cTokenInvalid = "token_invalid"
	cTokenReused  = "token_reused"
	cSessionEnded = "session_ended"
	cRate         = "rate"
	cCanceled     = "canceled"
	cDeadline     = "deadline"
	// cRefused and cUnreachable carry the target's own answer to a TCP
	// dial: the port is closed (RST), or the address does not exist on the
	// link (no ARP/NDP answer). Without them an isolated discovery engine
	// took a closed port for silence and gave up on live machines.
	cRefused     = "refused"
	cUnreachable = "unreachable"
	cOther       = "other"
)

type failedBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type resultBody struct {
	Summary  string `json:"summary"`
	Evidence []byte `json:"evidence,omitempty"`
	Error    string `json:"error,omitempty"`
}

// --- channel --------------------------------------------------------------

// channel is one end of the control socket.
type channel struct {
	c   *net.UnixConn
	wmu sync.Mutex
}

func newChannel(f *os.File) (*channel, error) {
	c, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		_ = c.Close()
		return nil, errors.New("isolation: control channel is not a unix socket")
	}
	return &channel{c: uc}, nil
}

func (ch *channel) close() { _ = ch.c.Close() }

// send writes one frame; file, when set, travels with it (SCM_RIGHTS). The
// caller keeps ownership of file.
func (ch *channel) send(t string, id uint64, body any, file *os.File) error {
	var raw json.RawMessage
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		raw = b
	}
	payload, err := json.Marshal(frame{T: t, ID: id, Body: raw})
	if err != nil {
		return err
	}
	limit := maxSmall
	if t == tResult || t == tExec { // evidence, and engine options such as trust anchors
		limit = maxFrame
	}
	if len(payload) > limit {
		return fmt.Errorf("isolation: %s frame of %d bytes exceeds %d", t, len(payload), limit)
	}
	buf := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(buf, uint32(len(payload))) // #nosec G115 -- bounded by maxFrame above
	copy(buf[4:], payload)

	ch.wmu.Lock()
	defer ch.wmu.Unlock()
	_ = ch.c.SetWriteDeadline(time.Now().Add(ioTimeout))
	if file == nil {
		_, err = ch.c.Write(buf) // loops until everything is written
		return err
	}
	// A frame with a descriptor is small and written by one sendmsg.
	n, _, err := ch.c.WriteMsgUnix(buf, syscall.UnixRights(int(file.Fd())), nil)
	if err == nil && n != len(buf) {
		err = io.ErrShortWrite
	}
	return err
}

// recv reads one frame. Descriptors that arrive with it are returned (and
// must be closed by the caller); when allowFD is false any descriptor is an
// error, and at most one descriptor is ever accepted per frame.
func (ch *channel) recv(allowFD bool) (frame, []*os.File, error) {
	var files []*os.File
	closeAll := func() {
		for _, f := range files {
			_ = f.Close()
		}
	}
	fail := func(err error) (frame, []*os.File, error) {
		closeAll()
		return frame{}, nil, err
	}
	readFull := func(p []byte) error {
		for got := 0; got < len(p); {
			oob := make([]byte, syscall.CmsgSpace(4))
			n, oobn, flags, _, err := ch.c.ReadMsgUnix(p[got:], oob)
			if oobn > 0 {
				msgs, perr := syscall.ParseSocketControlMessage(oob[:oobn])
				if perr != nil {
					return perr
				}
				for _, m := range msgs {
					fds, perr := syscall.ParseUnixRights(&m)
					if perr != nil {
						return perr
					}
					for _, fd := range fds {
						syscall.CloseOnExec(fd)
						files = append(files, os.NewFile(uintptr(fd), "received"))
					}
				}
			}
			if flags&syscall.MSG_CTRUNC != 0 {
				return errors.New("isolation: truncated control data")
			}
			// Refuse at once, not at the end of the frame: a peer must not
			// be able to pile descriptors up in the reader, one per read.
			if (!allowFD && len(files) > 0) || len(files) > 1 {
				return errors.New("isolation: unexpected descriptor")
			}
			got += n
			if err != nil {
				if got == len(p) && errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
			if n == 0 && oobn == 0 {
				return io.ErrNoProgress
			}
		}
		return nil
	}
	var hdr [4]byte
	if err := readFull(hdr[:]); err != nil {
		return fail(err)
	}
	size := binary.BigEndian.Uint32(hdr[:])
	if size == 0 || size > maxFrame {
		return fail(fmt.Errorf("isolation: frame of %d bytes refused", size))
	}
	body := make([]byte, size)
	if err := readFull(body); err != nil {
		return fail(err)
	}
	if !allowFD && len(files) > 0 {
		return fail(errors.New("isolation: unexpected descriptor"))
	}
	var f frame
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return fail(fmt.Errorf("isolation: malformed frame: %w", err))
	}
	if dec.More() {
		return fail(errors.New("isolation: trailing data after frame"))
	}
	if f.T != tResult && f.T != tExec && size > maxSmall {
		return fail(fmt.Errorf("isolation: %s frame of %d bytes exceeds %d", f.T, size, maxSmall))
	}
	return f, files, nil
}

// decode reads the body of f strictly into v. An absent body leaves v zero.
func decode(f frame, v any) error {
	if len(f.Body) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(f.Body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("isolation: malformed %s body: %w", f.T, err)
	}
	if dec.More() {
		return fmt.Errorf("isolation: trailing data in %s body", f.T)
	}
	return nil
}
