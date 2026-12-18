// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package remediation

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Ticket connectors (E10): an open action gets a ticket in the client's
// tool; the status is synchronised both ways:
//
//   - a ticket solved or closed in the tool makes the action "declared
//     fixed" (never "fixed": only an evaluation proves it);
//   - an action proven fixed by GHOST solves its ticket, with a comment
//     saying so.
//
// Tokens are secrets: they come from the environment (later the vault,
// E2), are sent only in headers, never journaled nor returned in an error.

// TicketSystem is one ticket tool.
type TicketSystem interface {
	Name() string
	Create(ctx context.Context, a Action) (Ticket, error)
	// Resolved reports whether the tool considers the ticket solved or
	// closed, with the tool's status name.
	Resolved(ctx context.Context, t Ticket) (bool, string, error)
	// Solve closes the ticket because GHOST verified the correction.
	Solve(ctx context.Context, t Ticket, note string) error
}

// ErrTicket wraps every connector failure (without secrets).
var ErrTicket = errors.New("remediation: ticket system")

func checkHTTPS(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: invalid URL", ErrTicket)
	}
	if u.Scheme == "https" {
		return u, nil
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && ip != nil && ip.IsLoopback() {
		return u, nil
	}
	return nil, fmt.Errorf("%w: the URL must be https (http only to a loopback address)", ErrTicket)
}

func client() *http.Client {
	return &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// do sends a JSON request and decodes a JSON answer into out (when not
// nil). The answer body is never copied into an error.
func do(ctx context.Context, c *http.Client, method, u string, headers map[string]string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return fmt.Errorf("%w: request", ErrTicket)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("%w: unreachable", ErrTicket)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%w: answered %d", ErrTicket, resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
		return fmt.Errorf("%w: unreadable answer", ErrTicket)
	}
	return nil
}

func ticketText(a Action) (title, body string) {
	title = fmt.Sprintf("[GHOST] %s — %s", a.Title, a.Target)
	if len(title) > 250 {
		title = title[:250]
	}
	body = fmt.Sprintf("Constat GHOST %s (règle %s, gravité %s) sur %s.\nÉchéance proposée : %s.\n"+
		"La correction sera vérifiée par GHOST lors de la prochaine évaluation : ce ticket sera alors résolu automatiquement.",
		a.ID, a.Rule, a.Severity, a.Target, a.Due.Format("2006-01-02"))
	return
}

// GLPI (REST API, apirest.php): an app token and a user token open a
// session; tickets are created, read and solved (status 5).
type GLPI struct {
	base, appToken, userToken string
	c                         *http.Client
}

// NewGLPI checks the API address (…/apirest.php) and the tokens.
func NewGLPI(base, appToken, userToken string) (*GLPI, error) {
	if _, err := checkHTTPS(base); err != nil {
		return nil, err
	}
	if appToken == "" || userToken == "" {
		return nil, fmt.Errorf("%w: glpi: app and user tokens are required", ErrTicket)
	}
	return &GLPI{base: strings.TrimRight(base, "/"), appToken: appToken, userToken: userToken, c: client()}, nil
}

func (g *GLPI) Name() string { return "glpi" }

func (g *GLPI) session(ctx context.Context) (map[string]string, func(), error) {
	var s struct {
		Token string `json:"session_token"`
	}
	h := map[string]string{"App-Token": g.appToken, "Authorization": "user_token " + g.userToken}
	if err := do(ctx, g.c, http.MethodGet, g.base+"/initSession", h, nil, &s); err != nil || s.Token == "" {
		return nil, nil, fmt.Errorf("%w: glpi: session refused", ErrTicket)
	}
	hs := map[string]string{"App-Token": g.appToken, "Session-Token": s.Token}
	return hs, func() { _ = do(context.Background(), g.c, http.MethodGet, g.base+"/killSession", hs, nil, nil) }, nil
}

func (g *GLPI) Create(ctx context.Context, a Action) (Ticket, error) {
	h, end, err := g.session(ctx)
	if err != nil {
		return Ticket{}, err
	}
	defer end()
	title, body := ticketText(a)
	urgency := map[string]int{"high": 4, "medium": 3, "low": 2}[string(a.Severity)]
	var out struct {
		ID int `json:"id"`
	}
	in := map[string]any{"input": map[string]any{"name": title, "content": body, "urgency": urgency, "type": 1}}
	if err := do(ctx, g.c, http.MethodPost, g.base+"/Ticket", h, in, &out); err != nil || out.ID == 0 {
		return Ticket{}, fmt.Errorf("%w: glpi: ticket not created", ErrTicket)
	}
	return Ticket{System: "glpi", Key: strconv.Itoa(out.ID)}, nil
}

// GLPI statuses: 1 new, 2 assigned, 3 planned, 4 waiting, 5 solved, 6 closed.
func (g *GLPI) Resolved(ctx context.Context, t Ticket) (bool, string, error) {
	h, end, err := g.session(ctx)
	if err != nil {
		return false, "", err
	}
	defer end()
	var out struct {
		Status int `json:"status"`
	}
	if err := do(ctx, g.c, http.MethodGet, g.base+"/Ticket/"+url.PathEscape(t.Key), h, nil, &out); err != nil {
		return false, "", err
	}
	name := map[int]string{1: "nouveau", 2: "en cours (attribué)", 3: "en cours (planifié)", 4: "en attente", 5: "résolu", 6: "clos"}[out.Status]
	return out.Status >= 5, name, nil
}

func (g *GLPI) Solve(ctx context.Context, t Ticket, note string) error {
	h, end, err := g.session(ctx)
	if err != nil {
		return err
	}
	defer end()
	if err := do(ctx, g.c, http.MethodPost, g.base+"/Ticket/"+url.PathEscape(t.Key)+"/ITILFollowup", h,
		map[string]any{"input": map[string]any{"itemtype": "Ticket", "items_id": t.Key, "content": note}}, nil); err != nil {
		return err
	}
	return do(ctx, g.c, http.MethodPut, g.base+"/Ticket/"+url.PathEscape(t.Key), h, map[string]any{"input": map[string]any{"status": 5}}, nil)
}

// Jira (REST API v2): basic authentication with an e-mail and an API
// token; issues created in a project, read by status category, and
// commented when GHOST verifies the correction (the transition to "Done"
// depends on each workflow: left to the team).
type Jira struct {
	base, project, user, token string
	c                          *http.Client
}

// NewJira checks the site, the project key and the credentials.
func NewJira(base, project, user, token string) (*Jira, error) {
	if _, err := checkHTTPS(base); err != nil {
		return nil, err
	}
	if project == "" || user == "" || token == "" || strings.ContainsAny(project, "/?# ") {
		return nil, fmt.Errorf("%w: jira: project, user and token are required", ErrTicket)
	}
	return &Jira{base: strings.TrimRight(base, "/"), project: project, user: user, token: token, c: client()}, nil
}

func (j *Jira) Name() string { return "jira" }

func (j *Jira) auth() map[string]string {
	req, _ := http.NewRequest(http.MethodGet, "http://x", nil)
	req.SetBasicAuth(j.user, j.token)
	return map[string]string{"Authorization": req.Header.Get("Authorization")}
}

func (j *Jira) Create(ctx context.Context, a Action) (Ticket, error) {
	title, body := ticketText(a)
	var out struct {
		Key string `json:"key"`
	}
	in := map[string]any{"fields": map[string]any{"project": map[string]string{"key": j.project}, "summary": title,
		"description": body, "issuetype": map[string]string{"name": "Task"}, "labels": []string{"ghost", "severity-" + string(a.Severity)}}}
	if err := do(ctx, j.c, http.MethodPost, j.base+"/rest/api/2/issue", j.auth(), in, &out); err != nil || out.Key == "" {
		return Ticket{}, fmt.Errorf("%w: jira: issue not created", ErrTicket)
	}
	return Ticket{System: "jira", Key: out.Key, URL: j.base + "/browse/" + out.Key}, nil
}

func (j *Jira) Resolved(ctx context.Context, t Ticket) (bool, string, error) {
	var out struct {
		Fields struct {
			Status struct {
				Name     string `json:"name"`
				Category struct {
					Key string `json:"key"`
				} `json:"statusCategory"`
			} `json:"status"`
		} `json:"fields"`
	}
	if err := do(ctx, j.c, http.MethodGet, j.base+"/rest/api/2/issue/"+url.PathEscape(t.Key)+"?fields=status", j.auth(), nil, &out); err != nil {
		return false, "", err
	}
	return out.Fields.Status.Category.Key == "done", out.Fields.Status.Name, nil
}

func (j *Jira) Solve(ctx context.Context, t Ticket, note string) error {
	return do(ctx, j.c, http.MethodPost, j.base+"/rest/api/2/issue/"+url.PathEscape(t.Key)+"/comment", j.auth(), map[string]string{"body": note}, nil)
}

// ServiceNow (Table API): incidents created, read by state, resolved
// (state 6) with a close note.
type ServiceNow struct {
	base, user, pass string
	c                *http.Client
}

// NewServiceNow checks the instance and the credentials.
func NewServiceNow(base, user, pass string) (*ServiceNow, error) {
	if _, err := checkHTTPS(base); err != nil {
		return nil, err
	}
	if user == "" || pass == "" {
		return nil, fmt.Errorf("%w: servicenow: user and password are required", ErrTicket)
	}
	return &ServiceNow{base: strings.TrimRight(base, "/"), user: user, pass: pass, c: client()}, nil
}

func (s *ServiceNow) Name() string { return "servicenow" }

func (s *ServiceNow) auth() map[string]string {
	req, _ := http.NewRequest(http.MethodGet, "http://x", nil)
	req.SetBasicAuth(s.user, s.pass)
	return map[string]string{"Authorization": req.Header.Get("Authorization")}
}

func (s *ServiceNow) Create(ctx context.Context, a Action) (Ticket, error) {
	title, body := ticketText(a)
	urgency := map[string]string{"high": "1", "medium": "2", "low": "3"}[string(a.Severity)]
	var out struct {
		Result struct {
			SysID  string `json:"sys_id"`
			Number string `json:"number"`
		} `json:"result"`
	}
	if err := do(ctx, s.c, http.MethodPost, s.base+"/api/now/table/incident", s.auth(),
		map[string]string{"short_description": title, "description": body, "urgency": urgency, "category": "security"}, &out); err != nil || out.Result.SysID == "" {
		return Ticket{}, fmt.Errorf("%w: servicenow: incident not created", ErrTicket)
	}
	return Ticket{System: "servicenow", Key: out.Result.SysID, URL: s.base + "/nav_to.do?uri=incident.do?sys_id=" + out.Result.SysID}, nil
}

// ServiceNow incident states: 1 new, 2 in progress, 3 on hold, 6 resolved,
// 7 closed, 8 canceled.
func (s *ServiceNow) Resolved(ctx context.Context, t Ticket) (bool, string, error) {
	var out struct {
		Result struct {
			State string `json:"state"`
		} `json:"result"`
	}
	if err := do(ctx, s.c, http.MethodGet, s.base+"/api/now/table/incident/"+url.PathEscape(t.Key)+"?sysparm_fields=state", s.auth(), nil, &out); err != nil {
		return false, "", err
	}
	st := out.Result.State
	name := map[string]string{"1": "nouveau", "2": "en cours", "3": "en attente", "6": "résolu", "7": "clos", "8": "annulé"}[st]
	return st == "6" || st == "7", name, nil
}

func (s *ServiceNow) Solve(ctx context.Context, t Ticket, note string) error {
	return do(ctx, s.c, http.MethodPatch, s.base+"/api/now/table/incident/"+url.PathEscape(t.Key), s.auth(),
		map[string]string{"state": "6", "close_code": "Solved (Permanently)", "close_notes": note}, nil)
}

// Webhook is the generic connector: GHOST posts signed JSON events
// (X-Ghost-Signature: sha256=HMAC(secret, timestamp "." body)); the tool
// answers the creation with {"key": …} and gives the status back through
// GET <url>/<key> → {"resolved": bool, "status": "…"}.
type Webhook struct {
	url    string
	secret []byte
	c      *http.Client
	now    func() time.Time
}

// NewWebhook checks the URL and the secret (32 bytes at least).
func NewWebhook(u, secret string, now func() time.Time) (*Webhook, error) {
	if _, err := checkHTTPS(u); err != nil {
		return nil, err
	}
	if len(secret) < 32 {
		return nil, fmt.Errorf("%w: webhook: the secret must be at least 32 bytes", ErrTicket)
	}
	if now == nil {
		now = time.Now
	}
	return &Webhook{url: strings.TrimRight(u, "/"), secret: []byte(secret), c: client(), now: now}, nil
}

func (w *Webhook) Name() string { return "webhook" }

func (w *Webhook) sign(body []byte) map[string]string {
	ts := strconv.FormatInt(w.now().Unix(), 10)
	m := hmac.New(sha256.New, w.secret)
	m.Write([]byte(ts + "."))
	m.Write(body)
	return map[string]string{"X-Ghost-Timestamp": ts, "X-Ghost-Signature": "sha256=" + hex.EncodeToString(m.Sum(nil))}
}

func (w *Webhook) post(ctx context.Context, u string, v, out any) error {
	b, _ := json.Marshal(v)
	return do(ctx, w.c, http.MethodPost, u, w.sign(b), json.RawMessage(b), out)
}

func (w *Webhook) Create(ctx context.Context, a Action) (Ticket, error) {
	title, body := ticketText(a)
	var out struct {
		Key string `json:"key"`
		URL string `json:"url"`
	}
	ev := map[string]any{"event": "action.created", "action": a.ID, "title": title, "description": body, "severity": a.Severity,
		"target": a.Target, "due": a.Due}
	if err := w.post(ctx, w.url, ev, &out); err != nil || out.Key == "" || strings.ContainsAny(out.Key, "/?#") {
		return Ticket{}, fmt.Errorf("%w: webhook: no ticket key returned", ErrTicket)
	}
	return Ticket{System: "webhook", Key: out.Key, URL: out.URL}, nil
}

func (w *Webhook) Resolved(ctx context.Context, t Ticket) (bool, string, error) {
	var out struct {
		Resolved bool   `json:"resolved"`
		Status   string `json:"status"`
	}
	if err := do(ctx, w.c, http.MethodGet, w.url+"/"+url.PathEscape(t.Key), w.sign(nil), nil, &out); err != nil {
		return false, "", err
	}
	if len(out.Status) > 64 {
		out.Status = out.Status[:64]
	}
	return out.Resolved, out.Status, nil
}

func (w *Webhook) Solve(ctx context.Context, t Ticket, note string) error {
	return w.post(ctx, w.url+"/"+url.PathEscape(t.Key), map[string]string{"event": "action.fixed", "key": t.Key, "note": note}, nil)
}

// SyncTickets opens a ticket for each open action without one, and
// synchronises the statuses both ways. Each change is journaled before.
// Failures are returned together; the others go on.
func (b *Book) SyncTickets(ctx context.Context, ts TicketSystem, now time.Time) (created, declared, solved int, err error) {
	var errs []error
	for _, a := range b.List() {
		switch {
		case a.Ticket == nil && a.Open() && a.Status != DeclaredFixed:
			t, e := ts.Create(ctx, a)
			if e != nil {
				errs = append(errs, e)
				continue
			}
			if e := b.setTicket(ctx, a.ID, t, "ticket "+t.System+" "+t.Key, nil, now); e != nil {
				errs = append(errs, e)
				continue
			}
			created++
		case a.Ticket != nil && a.Open() && a.Status != DeclaredFixed:
			done, name, e := ts.Resolved(ctx, *a.Ticket)
			if e != nil {
				errs = append(errs, e)
				continue
			}
			t := *a.Ticket
			t.Status = name
			var st *Status
			if done {
				d := DeclaredFixed
				st = &d
			}
			if e := b.setTicket(ctx, a.ID, t, "ticket "+name, st, now); e != nil {
				errs = append(errs, e)
				continue
			}
			if done {
				declared++
			}
		case a.Ticket != nil && a.Status == Fixed && a.Ticket.Status != "résolu par GHOST":
			note := "GHOST a vérifié la correction : une nouvelle évaluation du " + a.Closed.Format("2006-01-02") + " ne retrouve plus le constat."
			if e := ts.Solve(ctx, *a.Ticket, note); e != nil {
				errs = append(errs, e)
				continue
			}
			t := *a.Ticket
			t.Status = "résolu par GHOST"
			if e := b.setTicket(ctx, a.ID, t, "ticket résolu", nil, now); e != nil {
				errs = append(errs, e)
				continue
			}
			solved++
		}
	}
	return created, declared, solved, errors.Join(errs...)
}

func (b *Book) setTicket(ctx context.Context, id string, t Ticket, what string, st *Status, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	a, ok := b.actions[id]
	if !ok {
		return ErrUnknown
	}
	if a.Ticket != nil && *a.Ticket == t && st == nil {
		return nil
	}
	data := map[string]string{"action": id, "system": t.System, "ticket": t.Key, "change": what}
	if st != nil {
		data["status"] = string(*st)
	}
	if err := b.journal(ctx, "remediation.ticket", data); err != nil {
		return err
	}
	a.Ticket = &t
	if st != nil {
		a.Status = *st
		a.History = append(a.History, Change{At: now.UTC(), By: t.System, What: string(*st), Detail: "ticket " + t.Key + " résolu dans l'outil : à vérifier par une nouvelle évaluation"})
	}
	return b.save()
}
