// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
)

// The Red space of the console: authorized security evaluations (mandates,
// requests to the engines, approvals, emergency stop). The console decides
// nothing here: every operation is relayed to ghostd, which applies the
// decision point (Cedar), the approvals and its own journal, under the
// identity of the signed-in user. The console journals each action itself
// BEFORE relaying it (fail closed), and keeps the list of the requests it
// relayed so that a queue of pending approvals can be shown (ghostd has no
// listing of its own). An approval at L4 and above is signed offline with
// the approver's key: the private key never reaches the console.

func (s *Server) redRoutes() {
	s.mux.HandleFunc("GET /api/red/mandates", s.need(RoleReader, s.redMandates))
	s.mux.HandleFunc("POST /api/red/mandates", s.need(RoleAdmin, s.redPublish))
	s.mux.HandleFunc("GET /api/red/engines", s.need(RoleReader, s.redEngines))
	s.mux.HandleFunc("GET /api/red/assets", s.need(RoleReader, s.redAssets))
	s.mux.HandleFunc("GET /api/red/requests", s.need(RoleReader, s.redRequests))
	s.mux.HandleFunc("POST /api/red/submit", s.need(RoleAnalyst, s.redSubmit))
	s.mux.HandleFunc("POST /api/red/approval", s.need(RoleAnalyst, s.redApproval))
	s.mux.HandleFunc("POST /api/red/execute", s.need(RoleAnalyst, s.redExecute))
	s.mux.HandleFunc("POST /api/red/kill", s.need(RoleAnalyst, s.redKill))
	s.mux.HandleFunc("POST /api/red/kill/lift", s.need(RoleAdmin, s.redKillLift))
	s.mux.HandleFunc("POST /api/red/checkpoint", s.need(RoleAnalyst, s.redCheckpoint))
	s.mux.HandleFunc("GET /api/red/sweeps", s.need(RoleReader, s.redSweeps))
	s.mux.HandleFunc("POST /api/red/sweep", s.need(RoleAnalyst, s.redSweep))
	s.mux.HandleFunc("POST /api/red/sweep/stop", s.need(RoleAnalyst, s.redSweepStop))
}

// redRequest is one request relayed by the console, as kept in red/requests.jsonl.
type redRequest struct {
	ID       string            `json:"id"`
	At       time.Time         `json:"at"`
	By       string            `json:"by"`
	Request  ctl.RequestJSON   `json:"request"`
	Status   string            `json:"status"` // executed | denied | awaiting_approval | approved | refused | revoked
	Summary  string            `json:"summary,omitempty"`
	Reasons  []string          `json:"reasons,omitempty"`
	Approval *ctl.ApprovalJSON `json:"approval,omitempty"`
}

// redBook keeps the relayed requests, one JSON object per line, append-only.
type redBook struct {
	mu sync.Mutex
}

var redBooks sync.Map // workspace dir -> *redBook

func (w *Workspace) red() *redBook {
	b, _ := redBooks.LoadOrStore(w.Dir, &redBook{})
	return b.(*redBook)
}

const maxRedRequests = 2000

func (w *Workspace) redLoad() ([]redRequest, error) {
	f, err := os.Open(w.path("red", "requests.jsonl")) // #nosec G304 -- file of the workspace
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	latest := map[string]redRequest{}
	var order []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		var r redRequest
		if json.Unmarshal(sc.Bytes(), &r) != nil || r.ID == "" {
			continue
		}
		if _, seen := latest[r.ID]; !seen {
			order = append(order, r.ID)
		}
		latest[r.ID] = r // later lines carry the newer state
	}
	out := make([]redRequest, 0, len(order))
	for _, id := range order {
		out = append(out, latest[id])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	if len(out) > maxRedRequests {
		out = out[:maxRedRequests]
	}
	return out, nil
}

func (w *Workspace) redSave(r redRequest) error {
	b := w.red()
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := os.MkdirAll(w.path("red"), 0o700); err != nil {
		return err
	}
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(w.path("red", "requests.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- file of the workspace
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// redLatestOfScope finds the latest recorded request whose engine,
// technique and targets make the given remediation scope
// ("engine|technique|target1,target2", targets sorted).
func (w *Workspace) redLatestOfScope(scope string) (ctl.RequestJSON, bool) {
	all, _ := w.redLoad()
	for i := len(all) - 1; i >= 0; i-- {
		q := all[i].Request
		t := append([]string(nil), q.Targets...)
		sort.Strings(t)
		if q.Engine+"|"+q.Technique+"|"+strings.Join(t, ",") == scope {
			return q, true
		}
	}
	return ctl.RequestJSON{}, false
}

func (w *Workspace) redFind(id string) (redRequest, bool) {
	all, _ := w.redLoad()
	for _, r := range all {
		if r.ID == id {
			return r, true
		}
	}
	return redRequest{}, false
}

// callDaemon relays one operation to ghostd under the user's identity.
func (s *Server) callDaemon(ctx context.Context, op, user string, payload any) (json.RawMessage, error) {
	if s.cfg.DaemonSock == "" {
		return nil, errors.New("démon GHOST non relié (option -ghostd-sock)")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	raw, err := ctl.Call(ctx, s.cfg.DaemonSock, op, user, payload)
	return json.RawMessage(raw), err
}

func (s *Server) redMandates(w http.ResponseWriter, r *http.Request) {
	s.relayDaemon(w, r, ctl.OpMandateList, nil)
}

// redAssets lists the assets whose ownership is proven, with their real
// identifiers: a request targets identifiers, not asset IDs.
func (s *Server) redAssets(w http.ResponseWriter, r *http.Request) {
	s.relayDaemon(w, r, ctl.OpAssetsOwned, nil)
}

func (s *Server) redEngines(w http.ResponseWriter, r *http.Request) {
	s.relayDaemon(w, r, ctl.OpEngines, nil)
}

// redPublish publishes a mandate already signed by the client (the console
// never signs a mandate: it only hands the signed document to ghostd, which
// verifies every signature).
func (s *Server) redPublish(w http.ResponseWriter, r *http.Request) {
	var m json.RawMessage
	if err := readJSON(r, 1<<20, &m); err != nil {
		fail(w, http.StatusBadRequest, "mandat signé attendu (fichier JSON)")
		return
	}
	var probe struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(m, &probe)
	s.act(w, r, "red.mandate.publish", map[string]string{"mandate": probe.ID}, func() (any, error) {
		return s.callDaemon(r.Context(), ctl.OpMandatePublish, sessionOf(r).User, m)
	})
}

func (s *Server) redRequests(w http.ResponseWriter, r *http.Request) {
	all, err := s.w.redLoad()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	if all == nil {
		all = []redRequest{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": all})
}

// redSubmit relays a request to the engines. The requester is always the
// signed-in user: a request cannot be filed in someone else's name.
func (s *Server) redSubmit(w http.ResponseWriter, r *http.Request) {
	var in ctl.RequestJSON
	if err := readJSON(r, 64*1024, &in); err != nil {
		fail(w, http.StatusBadRequest, "requête invalide : "+err.Error())
		return
	}
	user := sessionOf(r).User
	in.As = user
	in.Justification = strings.TrimSpace(in.Justification)
	if err := in.Check(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	data := map[string]string{"mandate": in.Mandate, "engine": in.Engine, "technique": in.Technique,
		"targets": strings.Join(in.Targets, ","), "level": levelString(in.Level)}
	s.act(w, r, "red.submit", data, func() (any, error) {
		return s.redSubmitAs(r.Context(), user, in)
	})
}

// redSubmitAs relays a request to ghostd under user's identity, records it
// in the workspace and keeps the findings an execution returned.
func (s *Server) redSubmitAs(ctx context.Context, user string, in ctl.RequestJSON) (ctl.SubmitResult, error) {
	raw, err := s.callDaemon(ctx, ctl.OpSubmit, user, in)
	if err != nil {
		return ctl.SubmitResult{}, daemonRefusal(err)
	}
	var res ctl.SubmitResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return ctl.SubmitResult{}, err
	}
	for i, why := range res.Decision.Reasons {
		res.Decision.Reasons[i] = explainReason(why)
	}
	rec := redRequest{ID: res.Request.ID, At: time.Now().UTC(), By: user, Request: res.Request,
		Status: res.Status, Reasons: res.Decision.Reasons, Approval: res.Approval}
	if res.Result != nil {
		rec.Summary = res.Result.Summary
	}
	if rec.ID != "" {
		if err := s.w.redSave(rec); err != nil {
			return ctl.SubmitResult{}, err
		}
	}
	s.keepFindings(user, res)
	return res, nil
}

// redExecute submits again, exactly as recorded, a request whose approvals
// are granted: ghostd checks them against the request digest, so the
// request must not change. Only its requester may run it.
func (s *Server) redExecute(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID string `json:"id"`
	}
	if err := readJSON(r, 4096, &in); err != nil {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	rec, ok := s.w.redFind(in.ID)
	if !ok {
		fail(w, http.StatusNotFound, "demande inconnue")
		return
	}
	user := sessionOf(r).User
	if rec.By != user {
		fail(w, http.StatusForbidden, "seul le demandeur peut lancer sa demande approuvée")
		return
	}
	s.act(w, r, "red.execute", map[string]string{"request": rec.ID}, func() (any, error) {
		raw, err := s.callDaemon(r.Context(), ctl.OpSubmit, user, rec.Request)
		if err != nil {
			return nil, err
		}
		var res ctl.SubmitResult
		if err := json.Unmarshal(raw, &res); err != nil {
			return nil, err
		}
		next := rec
		next.Status, next.Reasons, next.Approval = res.Status, res.Decision.Reasons, res.Approval
		if res.Result != nil {
			next.Summary = res.Result.Summary
		}
		if err := s.w.redSave(next); err != nil {
			return nil, err
		}
		s.keepFindings(user, res)
		return res, nil
	})
}

// keepFindings stores the findings set an execution returned, so that the
// results and the remediation tracking see it (a retest proves a correction
// this way: same request, same basis, the set is replaced). A failure is
// journaled, never hidden; the execution itself already happened.
func (s *Server) keepFindings(user string, res ctl.SubmitResult) {
	if res.Result == nil || res.Result.Findings == nil {
		return
	}
	raw, err := json.Marshal(res.Result.Findings)
	if err == nil {
		_, err = s.w.AddSet(raw)
	}
	if err != nil {
		_ = s.w.Journal(user, "red.findings.unsaved", map[string]string{"request": res.Request.ID, "error": err.Error()})
	}
}

func levelString(l ctl.LevelJSON) string {
	b, _ := json.Marshal(l)
	return strings.Trim(string(b), `"`)
}

// redApproval presents, approves, refuses or revokes a relayed request.
func (s *Server) redApproval(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID        string `json:"id"`
		Action    string `json:"action"` // status | approve | refuse | revoke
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
	rec, ok := s.w.redFind(in.ID)
	if !ok {
		fail(w, http.StatusNotFound, "demande inconnue")
		return
	}
	// Through the console, an approval at L4 and above must carry the
	// approver's offline signature, whatever world.json says: console
	// account names are ghostd identities, so without a signature a console
	// administrator could create an account named after the client's
	// approver and stand in for them (double approval defeated).
	if in.Action == "approve" && int(rec.Request.Level) >= 4 && (strings.TrimSpace(in.KeyID) == "" || strings.TrimSpace(in.Signature) == "") {
		fail(w, http.StatusBadRequest, "une approbation L4 ou L5 doit être signée hors ligne (clé et signature)")
		return
	}
	if in.Action == "refuse" && strings.TrimSpace(in.Reason) == "" {
		fail(w, http.StatusBadRequest, "un refus doit être motivé")
		return
	}
	user := sessionOf(r).User
	req := ctl.ApprovalRequest{Request: rec.Request, Reason: in.Reason, KeyID: in.KeyID, Signature: strings.TrimSpace(in.Signature)}
	do := func() (any, error) {
		raw, err := s.callDaemon(r.Context(), op, user, req)
		if err != nil {
			return nil, err
		}
		var view ctl.ApprovalJSON
		if err := json.Unmarshal(raw, &view); err != nil {
			return nil, err
		}
		next := rec
		next.Approval = &view
		switch {
		case in.Action == "refuse" || view.Refused:
			next.Status = "refused"
		case in.Action == "revoke":
			next.Status = "revoked"
		case view.Satisfied && rec.Status == "awaiting_approval":
			next.Status = "approved"
		}
		if next.Status != rec.Status || in.Action != "status" {
			if err := s.w.redSave(next); err != nil {
				return nil, err
			}
		}
		return next, nil
	}
	if in.Action == "status" { // a read: no journal line needed
		v, err := do()
		if err != nil {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, v)
		return
	}
	s.act(w, r, "red.approval."+in.Action, map[string]string{"request": rec.ID, "key_id": in.KeyID}, do)
}

// redKill engages the emergency stop. It is never refused by the console
// itself: ghostd checks that the user is entitled to the scope.
func (s *Server) redKill(w http.ResponseWriter, r *http.Request) {
	var in ctl.KillRequest
	if err := readJSON(r, 4096, &in); err != nil || (in.Scope != "mandate" && in.Scope != "organisation" && in.Scope != "instance") {
		fail(w, http.StatusBadRequest, "portée : mandate, organisation ou instance")
		return
	}
	s.act(w, r, "red.kill", map[string]string{"scope": in.Scope, "id": in.ID}, func() (any, error) {
		return s.callDaemon(r.Context(), ctl.OpKill, sessionOf(r).User, in)
	})
}

// redKillLift lifts an organisation or instance stop. ghostd allows it only
// to an instance administrator and journals it before it takes effect.
func (s *Server) redKillLift(w http.ResponseWriter, r *http.Request) {
	var in ctl.KillRequest
	if err := readJSON(r, 4096, &in); err != nil || (in.Scope != "organisation" && in.Scope != "instance") {
		fail(w, http.StatusBadRequest, "portée : organisation ou instance (mandat arrêté : sudo ghost-perimetre --remplacer NOM)")
		return
	}
	s.act(w, r, "red.kill.lift", map[string]string{"scope": in.Scope, "id": in.ID}, func() (any, error) {
		return s.callDaemon(r.Context(), ctl.OpKillLift, sessionOf(r).User, in)
	})
}

func (s *Server) redCheckpoint(w http.ResponseWriter, r *http.Request) {
	s.act(w, r, "red.checkpoint", nil, func() (any, error) {
		return s.callDaemon(r.Context(), ctl.OpCheckpoint, sessionOf(r).User, nil)
	})
}

// redSweep starts a complete port sweep (C11): ghostd cuts the ports into
// batches and submits each one as an ordinary L2 request.
func (s *Server) redSweep(w http.ResponseWriter, r *http.Request) {
	var in ctl.SweepRequest
	if err := readJSON(r, 64*1024, &in); err != nil {
		fail(w, http.StatusBadRequest, "requête invalide : "+err.Error())
		return
	}
	user := sessionOf(r).User
	in.Request.As = user
	in.Request.Justification = strings.TrimSpace(in.Request.Justification)
	data := map[string]string{"mandate": in.Request.Mandate, "engine": in.Request.Engine, "technique": in.Request.Technique,
		"targets": strings.Join(in.Request.Targets, ","), "ports": in.Ports}
	s.act(w, r, "red.sweep", data, func() (any, error) {
		return s.callDaemon(r.Context(), ctl.OpSweepStart, user, in)
	})
}

func (s *Server) redSweeps(w http.ResponseWriter, r *http.Request) {
	s.relayDaemon(w, r, ctl.OpSweepStatus, ctl.SweepID{})
}

func (s *Server) redSweepStop(w http.ResponseWriter, r *http.Request) {
	var in ctl.SweepID
	if err := readJSON(r, 4096, &in); err != nil || in.ID == "" {
		fail(w, http.StatusBadRequest, "identifiant de balayage attendu")
		return
	}
	s.act(w, r, "red.sweep.stop", map[string]string{"id": in.ID}, func() (any, error) {
		return s.callDaemon(r.Context(), ctl.OpSweepStop, sessionOf(r).User, in)
	})
}
