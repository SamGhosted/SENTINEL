// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
)

// Blue responses (block an address, revoke a session, disable an account,
// isolate a host): prepared by ghostd from a detection, submitted, approved
// (they are L5: two approvals, at least one from the client, signed
// offline), applied, released. As for the Red space, the console decides
// nothing: it relays to ghostd under the signed-in user's identity and
// journals each action before relaying it.

func (s *Server) blueResponseRoutes() {
	s.mux.HandleFunc("GET /api/blue/responses", s.need(RoleReader, s.blueResponses))
	s.mux.HandleFunc("POST /api/blue/respond", s.need(RoleAnalyst, s.blueAct(ctl.OpBlueRespond, "blue.respond")))
	s.mux.HandleFunc("POST /api/blue/preview", s.need(RoleReader, s.blueAct(ctl.OpBluePreview, "blue.preview")))
	s.mux.HandleFunc("POST /api/blue/release", s.need(RoleAnalyst, s.blueAct(ctl.OpBlueRelease, "blue.release")))
	s.mux.HandleFunc("POST /api/blue/approval", s.need(RoleAnalyst, s.blueApproval))
	s.mux.HandleFunc("POST /api/blue/halt", s.need(RoleAnalyst, s.blueHalt))
	s.mux.HandleFunc("POST /api/blue/resume", s.need(RoleAdmin, s.blueResume))
}

func (s *Server) blueResponses(w http.ResponseWriter, r *http.Request) {
	s.relayDaemon(w, r, ctl.OpBlueResponses, ctl.BlueResponsesRequest{Limit: 200})
}

// blueAct relays an operation on one response, identified by its ID.
func (s *Server) blueAct(op, kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in ctl.BlueResponseID
		if err := readJSON(r, 1024, &in); err != nil || strings.TrimSpace(in.ID) == "" {
			fail(w, http.StatusBadRequest, "requête invalide")
			return
		}
		s.act(w, r, kind, map[string]string{"response": in.ID}, func() (any, error) {
			return s.callDaemon(r.Context(), op, sessionOf(r).User, in)
		})
	}
}

// blueApproval approves, refuses or revokes a response. The request is read
// back from ghostd by the response ID, never taken from the browser, and an
// approval must carry an offline signature (responses are L5).
func (s *Server) blueApproval(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID        string `json:"id"`
		Action    string `json:"action"`
		Reason    string `json:"reason,omitempty"`
		KeyID     string `json:"key_id,omitempty"`
		Signature string `json:"signature,omitempty"`
	}
	if err := readJSON(r, 16*1024, &in); err != nil {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	ops := map[string]string{"status": ctl.OpApprovalStatus, "approve": ctl.OpApprove, "refuse": ctl.OpRefuse, "revoke": ctl.OpRevoke}
	op, ok := ops[in.Action]
	if !ok {
		fail(w, http.StatusBadRequest, "action : status, approve, refuse ou revoke")
		return
	}
	if in.Action == "approve" && (strings.TrimSpace(in.KeyID) == "" || strings.TrimSpace(in.Signature) == "") {
		fail(w, http.StatusBadRequest, "une approbation L4 ou L5 doit être signée hors ligne (clé et signature)")
		return
	}
	if in.Action == "refuse" && strings.TrimSpace(in.Reason) == "" {
		fail(w, http.StatusBadRequest, "un refus doit être motivé")
		return
	}
	user := sessionOf(r).User
	raw, err := s.callDaemon(r.Context(), ctl.OpBlueResponses, user, ctl.BlueResponsesRequest{Limit: 1000})
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	var list []ctl.ResponseJSON
	_ = json.Unmarshal(raw, &list)
	var req *ctl.RequestJSON
	for i := range list {
		if list[i].ID == in.ID {
			req = &list[i].Request
			break
		}
	}
	if req == nil {
		fail(w, http.StatusNotFound, "réponse inconnue")
		return
	}
	payload := ctl.ApprovalRequest{Request: *req, Reason: in.Reason, KeyID: in.KeyID, Signature: strings.TrimSpace(in.Signature)}
	do := func() (any, error) { return s.callDaemon(r.Context(), op, user, payload) }
	if in.Action == "status" {
		v, err := do()
		if err != nil {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, v)
		return
	}
	s.act(w, r, "blue.approval."+in.Action, map[string]string{"response": in.ID, "key_id": in.KeyID}, do)
}

func (s *Server) blueHalt(w http.ResponseWriter, r *http.Request) {
	var in ctl.BlueHaltRequest
	_ = readJSON(r, 4096, &in)
	s.act(w, r, "blue.halt", map[string]string{"reason": in.Reason}, func() (any, error) {
		return s.callDaemon(r.Context(), ctl.OpBlueHalt, sessionOf(r).User, in)
	})
}

func (s *Server) blueResume(w http.ResponseWriter, r *http.Request) {
	s.act(w, r, "blue.resume", nil, func() (any, error) {
		return s.callDaemon(r.Context(), ctl.OpBlueResume, sessionOf(r).User, nil)
	})
}
