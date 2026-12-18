// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
)

// On-call duty from the console (E9): the rota and the open pages are
// ghostd's; the console relays, with the signed-in user as the identity
// (journaled by ghostd: acknowledgements, rota changes).

func (s *Server) relayDaemon(w http.ResponseWriter, r *http.Request, op string, payload any) {
	if s.demo {
		s.demoDaemon(w, op)
		return
	}
	if s.cfg.DaemonSock == "" {
		fail(w, http.StatusServiceUnavailable, "démon GHOST non relié (option -ghostd-sock)")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	raw, err := ctl.Call(ctx, s.cfg.DaemonSock, op, sessionOf(r).User, payload)
	if err != nil {
		code := http.StatusBadGateway
		var re *ctl.RemoteError
		if errors.As(err, &re) {
			code = http.StatusForbidden
		}
		fail(w, code, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

func (s *Server) onCallGet(w http.ResponseWriter, r *http.Request) {
	s.relayDaemon(w, r, ctl.OpBlueOnCall, nil)
}

func (s *Server) onCallAck(w http.ResponseWriter, r *http.Request) {
	var in ctl.BlueAckRequest
	if err := readJSON(r, 4096, &in); err != nil || in.Alert == "" {
		fail(w, http.StatusBadRequest, "requête invalide : {\"alert\": …}")
		return
	}
	s.relayDaemon(w, r, ctl.OpBlueAck, in)
}

// onCallSet replaces the rota (administrators; ghostd checks again that
// the identity is an instance administrator and journals the change).
func (s *Server) onCallSet(w http.ResponseWriter, r *http.Request) {
	var rota json.RawMessage
	if err := readJSON(r, 64<<10, &rota); err != nil {
		fail(w, http.StatusBadRequest, "planning d'astreinte invalide")
		return
	}
	s.relayDaemon(w, r, ctl.OpBlueOnCallSet, rota)
}
