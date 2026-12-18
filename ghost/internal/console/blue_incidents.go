// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"net/http"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
)

// Incidents (B17, B18): the grouped alerts and the analyst's work on a
// case. As elsewhere, the console decides nothing: it relays to ghostd
// under the signed-in user's identity, journaling every change first.

// caseOps are the case operations the console relays; read-only ones are
// open to readers.
var caseOps = map[string]struct {
	op    string
	write bool
}{
	"list": {ctl.OpBlueCaseList, false}, "show": {ctl.OpBlueCaseShow, false}, "timeline": {ctl.OpBlueCaseTimeline, false},
	"sla": {ctl.OpBlueCaseSLA, false}, "incident": {ctl.OpBlueCaseIncident, false},
	"open": {ctl.OpBlueCaseOpen, true}, "link": {ctl.OpBlueCaseLink, true}, "note": {ctl.OpBlueCaseNote, true},
	"status": {ctl.OpBlueCaseStatus, true}, "assign": {ctl.OpBlueCaseAssign, true}, "priority": {ctl.OpBlueCasePriority, true},
	"task": {ctl.OpBlueCaseTask, true}, "hypothesis": {ctl.OpBlueCaseHypothesis, true}, "merge": {ctl.OpBlueCaseMerge, true},
	"split": {ctl.OpBlueCaseSplit, true}, "export": {ctl.OpBlueCaseExport, true},
	"ticket": {ctl.OpBlueCaseTicket, true}, "ticket-sync": {ctl.OpBlueCaseTicketSync, true},
}

func (s *Server) incidentRoutes() {
	s.mux.HandleFunc("GET /api/blue/incidents", s.need(RoleReader, func(w http.ResponseWriter, r *http.Request) {
		s.relayDaemon(w, r, ctl.OpBlueIncidents, nil)
	}))
	s.mux.HandleFunc("POST /api/blue/case/{action}", s.need(RoleReader, s.blueCase))
	s.mux.HandleFunc("POST /api/blue/ask", s.need(RoleReader, func(w http.ResponseWriter, r *http.Request) {
		var in ctl.BlueAskRequest
		if err := readJSON(r, 4096, &in); err != nil {
			fail(w, http.StatusBadRequest, "requête invalide")
			return
		}
		s.act(w, r, "blue.ask", map[string]string{"alert": in.Alert}, func() (any, error) {
			return s.callDaemon(r.Context(), ctl.OpBlueAsk, sessionOf(r).User, in)
		})
	}))
}

func (s *Server) blueCase(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	c, ok := caseOps[action]
	if !ok {
		fail(w, http.StatusNotFound, "opération inconnue")
		return
	}
	if c.write && !can(sessionOf(r).Role, RoleAnalyst) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": tr(w, "rôle insuffisant : ") + RoleAnalyst + tr(w, " requis")})
		return
	}
	var in ctl.BlueCaseRequest
	if err := readJSON(r, 64*1024, &in); err != nil {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	if !c.write {
		s.relayDaemon(w, r, c.op, in)
		return
	}
	s.act(w, r, "blue.case."+action, map[string]string{"case": in.ID}, func() (any, error) {
		return s.callDaemon(r.Context(), c.op, sessionOf(r).User, in)
	})
}
