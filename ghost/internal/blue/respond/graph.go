// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Microsoft Graph identity responses (B24). The endpoint URL is
// https://graph.microsoft.com/v1.0 (the enforcement point being the Graph
// host declared in the mandate), the token an application token with
// User.EnableDisableAccount.All and User.RevokeSessions.All, read from the
// environment or from a file a separate renewer keeps fresh: GHOST itself
// never reaches the identity provider's token service.
//
//   - account-disable: PATCH /users/{id} {"accountEnabled": false}; read
//     back with $select=accountEnabled; released by enabling the account.
//   - session-revoke: POST /users/{id}/revokeSignInSessions; read back
//     with signInSessionsValidFromDateTime; nothing to release (sessions
//     revoked stay revoked).

// ProtocolGraph is the Microsoft Graph protocol of an endpoint.
const ProtocolGraph = "graph"

var graphActions = map[Action]bool{ActionAccountDisable: true, ActionSessionRevoke: true, ActionPrivilegeRemove: true, ActionMailRuleDisable: true}

var graphIDRE = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)

// graphMemberID resolves the account to its object ID (membership
// references need it).
func (x *APIExecutor) graphMemberID(ctx context.Context, o Order, user string) (string, error) {
	status, body, err := x.call(ctx, o, http.MethodGet, user+"?$select=id", nil)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("%w: Graph status %d", ErrAPI, status)
	}
	var u struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(body, &u) != nil || !graphIDRE.MatchString(u.ID) {
		return "", fmt.Errorf("%w: unreadable account ID", ErrAPI)
	}
	return u.ID, nil
}

// graphMembership removes (or, add, puts back) the account in the group.
func (x *APIExecutor) graphMembership(ctx context.Context, o Order, user string, add bool) error {
	id, err := x.graphMemberID(ctx, o, user)
	if err != nil {
		return err
	}
	g := "/groups/" + x.eps[o.Action].group + "/members"
	var status int
	if add {
		body, _ := json.Marshal(map[string]string{"@odata.id": "https://graph.microsoft.com/v1.0/directoryObjects/" + id})
		status, _, err = x.call(ctx, o, http.MethodPost, g+"/$ref", body)
	} else {
		status, _, err = x.call(ctx, o, http.MethodDelete, g+"/"+id+"/$ref", nil)
	}
	if err != nil {
		return err
	}
	switch {
	case status == http.StatusNoContent || status == http.StatusOK:
		return nil
	case !add && status == http.StatusNotFound, add && status == http.StatusBadRequest:
		return nil // already out / already in
	}
	return fmt.Errorf("%w: Graph status %d", ErrAPI, status)
}

// graphSubjectRE accepts an object ID or a user principal name.
var graphSubjectRE = regexp.MustCompile(`^[A-Za-z0-9._'+-]{1,64}(@[A-Za-z0-9.-]{1,190})?$`)

func graphUser(o Order) (string, error) {
	if !graphSubjectRE.MatchString(o.Subject) {
		return "", fmt.Errorf("%w: invalid account %q", ErrAPI, o.Subject)
	}
	return "/users/" + url.PathEscape(o.Subject), nil
}

func (x *APIExecutor) graphApply(ctx context.Context, o Order) (Receipt, error) {
	user, err := graphUser(o)
	if err != nil {
		return Receipt{}, err
	}
	now := x.clock.Now().UTC()
	var status int
	switch o.Action {
	case ActionAccountDisable:
		status, _, err = x.call(ctx, o, http.MethodPatch, user, []byte(`{"accountEnabled":false}`))
	case ActionSessionRevoke:
		status, _, err = x.call(ctx, o, http.MethodPost, user+"/revokeSignInSessions", nil)
	case ActionPrivilegeRemove:
		if err := x.graphMembership(ctx, o, user, false); err != nil {
			return Receipt{}, err
		}
		status = http.StatusNoContent
	case ActionMailRuleDisable:
		rules, err := x.graphForwardingRules(ctx, o, user, true)
		if err != nil {
			return Receipt{}, err
		}
		for _, id := range rules {
			st, _, err := x.call(ctx, o, http.MethodPatch, user+"/mailFolders/inbox/messageRules/"+url.PathEscape(id), []byte(`{"isEnabled":false}`))
			if err != nil {
				return Receipt{}, err
			}
			if st != http.StatusOK && st != http.StatusNoContent {
				return Receipt{}, fmt.Errorf("%w: Graph status %d", ErrAPI, st)
			}
		}
		status = http.StatusNoContent
	default:
		return Receipt{}, fmt.Errorf("%w: %s is not a Graph response", ErrAPI, o.Action)
	}
	if err != nil {
		return Receipt{}, err
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return Receipt{}, fmt.Errorf("%w: Graph status %d", ErrAPI, status)
	}
	return Receipt{Ref: "graph:" + o.RequestID, ExpiresAt: now.Add(o.Duration)}, nil
}

func (x *APIExecutor) graphRelease(ctx context.Context, o Order) error {
	if o.Action == ActionSessionRevoke || o.Action == ActionMailRuleDisable {
		return nil // revoked sessions are not restored; a forwarding rule is re-enabled by a person
	}
	user, err := graphUser(o)
	if err != nil {
		return err
	}
	if o.Action == ActionPrivilegeRemove {
		return x.graphMembership(ctx, o, user, true)
	}
	status, _, err := x.call(ctx, o, http.MethodPatch, user, []byte(`{"accountEnabled":true}`))
	if err != nil {
		return err
	}
	switch status {
	case http.StatusOK, http.StatusNoContent, http.StatusNotFound:
		return nil
	}
	return fmt.Errorf("%w: Graph status %d", ErrAPI, status)
}

func (x *APIExecutor) graphVerify(ctx context.Context, o Order, rc Receipt) (bool, error) {
	user, err := graphUser(o)
	if err != nil {
		return false, err
	}
	if o.Action == ActionMailRuleDisable {
		left, err := x.graphForwardingRules(ctx, o, user, true)
		return err == nil && len(left) == 0, err
	}
	if o.Action == ActionPrivilegeRemove {
		// memberOf/{group} answers 404 once the account is out of it.
		status, _, err := x.call(ctx, o, http.MethodGet, user+"/memberOf/"+x.eps[o.Action].group+"?$select=id", nil)
		if err != nil {
			return false, err
		}
		switch status {
		case http.StatusNotFound:
			return true, nil
		case http.StatusOK:
			return false, nil
		}
		return false, fmt.Errorf("%w: Graph status %d", ErrAPI, status)
	}
	status, body, err := x.call(ctx, o, http.MethodGet, user+"?$select=accountEnabled,signInSessionsValidFromDateTime", nil)
	if err != nil {
		return false, err
	}
	if status == http.StatusNotFound {
		return false, nil
	}
	if status != http.StatusOK {
		return false, fmt.Errorf("%w: Graph status %d", ErrAPI, status)
	}
	var u struct {
		AccountEnabled *bool  `json:"accountEnabled"`
		ValidFrom      string `json:"signInSessionsValidFromDateTime"`
	}
	if err := json.Unmarshal(body, &u); err != nil {
		return false, fmt.Errorf("%w: unreadable Graph answer", ErrAPI)
	}
	switch o.Action {
	case ActionAccountDisable:
		return u.AccountEnabled != nil && !*u.AccountEnabled, nil
	case ActionSessionRevoke:
		t, err := time.Parse(time.RFC3339, u.ValidFrom)
		if err != nil {
			return false, nil
		}
		applied := rc.ExpiresAt.Add(-o.Duration)
		return !t.Before(applied.Add(-2 * time.Minute)), nil // clock skew
	}
	return false, ErrCannotVerify
}

// graphForwardingRules lists the inbox rules (enabled only, when
// enabledOnly) that forward or redirect outside the account's domain.
func (x *APIExecutor) graphForwardingRules(ctx context.Context, o Order, user string, enabledOnly bool) ([]string, error) {
	status, body, err := x.call(ctx, o, http.MethodGet, user+"/mailFolders/inbox/messageRules", nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("%w: Graph status %d", ErrAPI, status)
	}
	type addr struct {
		EmailAddress struct {
			Address string `json:"address"`
		} `json:"emailAddress"`
	}
	var r struct {
		Value []struct {
			ID        string `json:"id"`
			IsEnabled bool   `json:"isEnabled"`
			Actions   struct {
				ForwardTo             []addr `json:"forwardTo"`
				ForwardAsAttachmentTo []addr `json:"forwardAsAttachmentTo"`
				RedirectTo            []addr `json:"redirectTo"`
			} `json:"actions"`
		} `json:"value"`
	}
	if json.Unmarshal(body, &r) != nil {
		return nil, fmt.Errorf("%w: unreadable Graph answer", ErrAPI)
	}
	home := ""
	if i := strings.LastIndex(o.Subject, "@"); i >= 0 {
		home = strings.ToLower(o.Subject[i+1:])
	}
	var out []string
	for _, rule := range r.Value {
		if enabledOnly && !rule.IsEnabled {
			continue
		}
		external := false
		for _, l := range [][]addr{rule.Actions.ForwardTo, rule.Actions.ForwardAsAttachmentTo, rule.Actions.RedirectTo} {
			for _, a := range l {
				d := strings.ToLower(a.EmailAddress.Address)
				if i := strings.LastIndex(d, "@"); i < 0 || home == "" || d[i+1:] != home {
					external = true
				}
			}
		}
		if external && rule.ID != "" && len(rule.ID) <= 512 {
			out = append(out, rule.ID)
		}
	}
	return out, nil
}
