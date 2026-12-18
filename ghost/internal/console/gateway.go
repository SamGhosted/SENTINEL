// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"net/http"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/apicu"
)

// Apicu gateway mode from the console (E6): the zone plan is published as
// part of the agent's signed policy (applied with an automatic rollback by
// the agent); learned flows become proposals the administrator validates.

func (s *Server) gatewayRoutes() {
	s.mux.HandleFunc("POST /api/apicu/gateway/preview", s.need(RoleAnalyst, s.gatewayPreview))
	s.mux.HandleFunc("POST /api/apicu/gateway", s.need(RoleAdmin, s.gatewayPublish))
	s.mux.HandleFunc("POST /api/apicu/gateway/learn", s.need(RoleAnalyst, s.gatewayLearn))
}

// gatewayPreview checks a plan and explains each rule, without publishing.
func (s *Server) gatewayPreview(w http.ResponseWriter, r *http.Request) {
	var g apicu.Gateway
	if err := readJSON(r, 1<<20, &g); err != nil {
		fail(w, http.StatusBadRequest, "plan invalide")
		return
	}
	if err := g.Check(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"explain": g.Render()})
}

func (s *Server) gatewayPublish(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Agent   string
		Gateway apicu.Gateway
	}
	if err := readJSON(r, 1<<20, &in); err != nil || in.Agent == "" {
		fail(w, http.StatusBadRequest, "agent et plan requis")
		return
	}
	if err := in.Gateway.Check(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	var ids []string
	for _, x := range in.Gateway.Rules {
		ids = append(ids, x.ID)
	}
	s.act(w, r, "apicu.gateway", map[string]string{"agent": in.Agent, "rules": strings.Join(ids, ","), "ghost": strings.Join(in.Gateway.GHOST, ",")}, func() (any, error) {
		p, err := s.w.PolicySource(in.Agent)
		if err != nil {
			return nil, err
		}
		g := in.Gateway
		p.Gateway = &g
		p.Network.Unban = nil
		v, err := s.w.PublishPolicy(p)
		return map[string]any{"policy_version": v, "explain": g.Render(),
			"note": "l'agent applique le plan à l'essai : il est retiré automatiquement s'il ne peut plus joindre la console dans les 2 minutes"}, err
	})
}

func (s *Server) gatewayLearn(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Gateway apicu.Gateway
		Flows   []apicu.Flow
		Min     int
	}
	if err := readJSON(r, 32<<20, &in); err != nil {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	if err := in.Gateway.Check(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"proposals": apicu.LearnFlows(in.Gateway, in.Flows, in.Min),
		"note": "propositions à valider : rien d'appris n'est appliqué sans la décision de l'administrateur"})
}
