package respond

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Microsoft Defender for Endpoint host isolation (B25). The endpoint URL
// is https://api.securitycenter.microsoft.com/api (the enforcement point
// being the Defender API host in the mandate); the token an application
// token with Machine.Isolate and Machine.Read.All, from the environment or
// a token file kept fresh by a renewer.
//
//   - apply: find the machine by DNS name, POST machines/{id}/isolate
//     (Full); the reference is the machine action's ID;
//   - verify: GET machineActions/{ref}; "Succeeded" confirms, "Pending" or
//     "InProgress" leaves the response sent, anything else is a failure;
//   - release: POST machines/{id}/unisolate.

// ProtocolDefender is Defender for Endpoint's protocol.
const ProtocolDefender = "defender"

var (
	mdeHostRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)
	mdeIDRE   = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
)

func (x *APIExecutor) mdeMachine(ctx context.Context, o Order) (string, error) {
	if !mdeHostRE.MatchString(o.Subject) {
		return "", fmt.Errorf("%w: invalid host %q", ErrAPI, o.Subject)
	}
	q := url.Values{"$filter": {"computerDnsName eq '" + strings.ToLower(o.Subject) + "'"}}
	status, body, err := x.call(ctx, o, http.MethodGet, "/machines?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("%w: Defender status %d", ErrAPI, status)
	}
	var r struct {
		Value []struct {
			ID string `json:"id"`
		} `json:"value"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return "", fmt.Errorf("%w: unreadable Defender answer", ErrAPI)
	}
	if len(r.Value) != 1 || !mdeIDRE.MatchString(r.Value[0].ID) {
		return "", fmt.Errorf("%w: %d machines named %q", ErrAPI, len(r.Value), o.Subject)
	}
	return r.Value[0].ID, nil
}

func (x *APIExecutor) mdeAction(ctx context.Context, o Order, verb string) (string, error) {
	id, err := x.mdeMachine(ctx, o)
	if err != nil {
		return "", err
	}
	body, _ := json.Marshal(map[string]string{"Comment": "GHOST " + o.RequestID, "IsolationType": "Full"})
	if verb == "unisolate" {
		body, _ = json.Marshal(map[string]string{"Comment": "GHOST release " + o.RequestID})
	}
	status, answer, err := x.call(ctx, o, http.MethodPost, "/machines/"+id+"/"+verb, body)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return "", fmt.Errorf("%w: Defender status %d", ErrAPI, status)
	}
	var a struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(answer, &a) != nil || !refRE.MatchString(a.ID) {
		return "", fmt.Errorf("%w: the answer has no valid action ID", ErrAPI)
	}
	return a.ID, nil
}

func (x *APIExecutor) mdeApply(ctx context.Context, o Order) (Receipt, error) {
	ref, err := x.mdeAction(ctx, o, "isolate")
	if err != nil {
		return Receipt{}, err
	}
	return Receipt{Ref: ref, ExpiresAt: x.clock.Now().UTC().Add(o.Duration)}, nil
}

func (x *APIExecutor) mdeRelease(ctx context.Context, o Order) error {
	_, err := x.mdeAction(ctx, o, "unisolate")
	return err
}

func (x *APIExecutor) mdeVerify(ctx context.Context, o Order, rc Receipt) (bool, error) {
	if !refRE.MatchString(rc.Ref) {
		return false, fmt.Errorf("%w: invalid reference", ErrAPI)
	}
	status, body, err := x.call(ctx, o, http.MethodGet, "/machineactions/"+url.PathEscape(rc.Ref), nil)
	if err != nil {
		return false, err
	}
	if status == http.StatusNotFound {
		return false, nil
	}
	if status != http.StatusOK {
		return false, fmt.Errorf("%w: Defender status %d", ErrAPI, status)
	}
	var a struct {
		Status string `json:"status"`
	}
	if json.Unmarshal(body, &a) != nil {
		return false, fmt.Errorf("%w: unreadable Defender answer", ErrAPI)
	}
	switch a.Status {
	case "Succeeded":
		return true, nil
	case "Pending", "InProgress":
		return false, ErrCannotVerify
	}
	return false, nil
}
