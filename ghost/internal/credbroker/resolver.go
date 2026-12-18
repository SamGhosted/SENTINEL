// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package credbroker

import (
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// DefaultHandleParam is the request parameter that carries the opaque, non-
// secret credential handle (never the secret itself).
const DefaultHandleParam = "cred_handle"

// RequestResolver adapts a Resolver to the parent-side credential-resolver the
// assembly injects into engines (app.Config.CredentialResolver): it reads the
// opaque handle from req.Params[handleParam] and the request host from
// req.Params[hostParam] (or the first target), resolves it to an injector and
// returns the resolved header. The secret appears only as the returned value,
// handed straight to the isolated child; it is never logged or retained here.
//
// ok is false (fail closed) when the request references no handle, the host is
// empty, resolution fails (unknown handle, out of scope, no credential) or the
// resolved header is empty. A false means no authenticated header is added.
func RequestResolver(r Resolver, handleParam, hostParam string) func(model.ActionRequest) (name, value string, ok bool) {
	return func(req model.ActionRequest) (string, string, bool) {
		if r == nil {
			return "", "", false
		}
		handle := strings.TrimSpace(req.Params[handleParam])
		if handle == "" {
			return "", "", false // the request references no credential
		}
		// Decision (L5 preproduction, witness-vs-witness): a credential is
		// only given to a level-5 request, which the decision point allows
		// only on assets marked preproduction with signed approvals (D57).
		if req.Level != model.L5 {
			return "", "", false
		}
		host := strings.TrimSpace(req.Params[hostParam])
		if host == "" && len(req.Targets) > 0 {
			host = strings.TrimSpace(req.Targets[0])
		}
		if host == "" {
			return "", "", false
		}
		inj, err := r.Resolve(handle, host)
		if err != nil || inj == nil {
			return "", "", false // fail closed: unknown handle, out of scope, ...
		}
		// The header goes to every address the request targets, not only to
		// the host named in the request: each target must be in the
		// credential's scope too, or no credential is given (fail closed).
		if len(req.Targets) == 0 {
			return "", "", false
		}
		for _, t := range req.Targets {
			if _, err := r.Resolve(handle, strings.TrimSpace(t)); err != nil {
				return "", "", false
			}
		}
		var name, value string
		inj.Apply(func(n, v string) { name, value = n, v })
		if name == "" || value == "" {
			return "", "", false
		}
		return name, value, true
	}
}
