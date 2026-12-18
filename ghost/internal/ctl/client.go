// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
)

// RemoteError is an error answered by the server. Data may carry the part of
// the answer that goes with it (for example the decision of a request that
// failed after it).
type RemoteError struct {
	Msg  string
	Data json.RawMessage
}

func (e *RemoteError) Error() string { return e.Msg }

// ErrNoServer: nothing listens on the socket.
var ErrNoServer = errors.New("no ghostd server is listening (start one with: ghostd serve)")

// Call sends one operation to the server at sock and returns the raw data of
// the answer. as is the declared identity (local development: not
// authenticated). A refusal comes back as *RemoteError.
func Call(ctx context.Context, sock, op, as string, data any) (json.RawMessage, error) {
	env := Envelope{Op: op, As: as}
	if data != nil {
		b, err := json.Marshal(data)
		if err != nil {
			return nil, err
		}
		env.Data = b
	}
	line, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", sock)
	if err != nil {
		return nil, fmt.Errorf("%w (%v)", ErrNoServer, err)
	}
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if _, err := c.Write(append(line, '\n')); err != nil {
		return nil, err
	}
	out, err := bufio.NewReader(io.LimitReader(c, maxResponseBytes+1)).ReadBytes('\n')
	if err != nil && !(errors.Is(err, io.EOF) && len(out) > 0) {
		return nil, fmt.Errorf("no answer from the server: %w", err)
	}
	if len(out) > maxResponseBytes {
		return nil, errors.New("answer too large")
	}
	var resp Response
	if err := json.Unmarshal(out, &resp); err != nil {
		return nil, fmt.Errorf("malformed answer: %w", err)
	}
	if !resp.OK {
		return nil, &RemoteError{Msg: resp.Error, Data: resp.Data}
	}
	return resp.Data, nil
}
