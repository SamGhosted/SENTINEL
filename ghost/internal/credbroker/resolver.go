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
		var name, value string
		inj.Apply(func(n, v string) { name, value = n, v })
		if name == "" || value == "" {
			return "", "", false
		}
		return name, value, true
	}
}
