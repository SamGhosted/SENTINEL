// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// requestID is deterministic: one alert yields at most one request per
// response type.
func requestID(alertID string, a Action) string {
	sum := sha256.Sum256([]byte(alertID + "\x00" + string(a)))
	return "resp-" + hex.EncodeToString(sum[:])[:24]
}

// Why plan did not build a request.
type skip int

const (
	planned skip = iota
	inapplicable
	protectedSubject
	fragileSubject // a host the administrator declared fragile: nothing acts on it
)

// plan builds the request of one playbook entry for one alert. It reports
// why not when the response does not apply (the alert is not about the
// entity the action needs, or the entity value is not usable), or when the
// subject is protected by the administrator.
func plan(s Settings, p Play, prop Proposal, a detect.Alert, now time.Time) (model.ActionRequest, skip) {
	if a.Entity.Kind != prop.Subject || a.MandateID == "" {
		return model.ActionRequest{}, inapplicable
	}
	subject, ok := checkSubject(prop, a.Entity.Value)
	if !ok {
		return model.ActionRequest{}, inapplicable
	}
	if s.protects(prop, subject) {
		return model.ActionRequest{}, protectedSubject
	}
	if prop.OnHost && s.hostClass(subject) == ClassFragile {
		return model.ActionRequest{}, fragileSubject
	}
	target := subject
	if !prop.OnHost {
		target = s.Enforcement[p.Action]
	}
	d := time.Duration(p.DurationMinutes) * time.Minute
	return model.ActionRequest{
		ID: requestID(a.ID, p.Action), MandateID: a.MandateID, Engine: EngineName, Technique: string(p.Action),
		RequestedBy: s.Responder, Targets: []string{target}, Level: prop.Level,
		Params: map[string]string{
			"campaign":               Campaign,
			policy.ParamRollbackPlan: fmt.Sprintf("automatic release after %d s; an operator can release earlier", int(d/time.Second)),
			ParamDuration:            strconv.Itoa(int(d / time.Second)),
			ParamAlert:               a.ID,
			ParamRule:                a.Rule,
			prop.Param:               subject,
			// The token covers the enforcement API's port only.
			"ports":     strconv.Itoa(s.port(p.Action)),
			"protocols": "tcp",
			// One call to the enforcement API: without a declared rate the
			// token would reserve the whole mandate budget until it expires,
			// and the release (or any other request) would be refused.
			ParamRate: ResponseRate,
		},
		Justification: fmt.Sprintf("blue alert %s: rule %s, severity %s", a.ID, a.Rule, a.Severity),
		CreatedAt:     now.UTC().Truncate(time.Second),
	}, planned
}

// ParamRate is the policy's declared request rate; ResponseRate is what one
// response needs (a single call to the enforcement API).
const (
	ParamRate    = "rate_rps"
	ResponseRate = "1"
)

// releaseRequest builds the request lifting an applied response: same
// mandate, target and subject, L5, asked by who.
func releaseRequest(s Settings, o Response, id, who string, now time.Time) (model.ActionRequest, error) {
	p, ok := proposal(o.Action)
	if !ok {
		return model.ActionRequest{}, ErrUnknownResponse
	}
	subject := o.Request.Params[p.Param]
	if len(o.Request.Targets) != 1 || subject == "" {
		return model.ActionRequest{}, errors.New("respond: the applied response has no single target or subject")
	}
	return model.ActionRequest{
		ID: id, MandateID: o.Request.MandateID, Engine: EngineName, Technique: ReleaseTechnique,
		RequestedBy: who, Targets: []string{o.Request.Targets[0]}, Level: model.L5,
		Params: map[string]string{
			"campaign":               Campaign,
			policy.ParamRollbackPlan: "the response can be applied again by a new alert or by hand",
			ParamReleases:            o.ID,
			ParamReleasedAction:      string(o.Action),
			ParamRef:                 o.Ref,
			ParamRule:                o.Rule,
			ParamAlert:               o.Alert,
			p.Param:                  subject,
			"ports":                  strconv.Itoa(s.port(o.Action)),
			"protocols":              "tcp",
			ParamRate:                ResponseRate,
		},
		Justification: fmt.Sprintf("release of response %s (%s) before its term", o.ID, o.Action),
		CreatedAt:     now.UTC().Truncate(time.Second),
	}, nil
}

// checkSubject validates and normalizes the entity value for an action. The
// value was validated at collection; it is checked again here because it
// becomes a parameter of an action on a system.
func checkSubject(p Proposal, v string) (string, bool) {
	switch p.Param {
	case "address":
		return checkAddress(v)
	case "account":
		return checkAccount(v)
	case "host":
		return checkHost(v)
	case "domain":
		return checkDomain(v)
	case "key_id":
		if len(v) < 4 || len(v) > 128 || strings.Trim(v, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:-") != "" {
			return "", false
		}
		return v, true
	case "sha256":
		h := strings.ToLower(v)
		if len(h) != 64 || strings.Trim(h, "0123456789abcdef") != "" {
			return "", false
		}
		return h, true
	}
	return "", false
}

func checkAddress(v string) (string, bool) {
	ip, err := netip.ParseAddr(v)
	if err != nil || ip.Zone() != "" {
		return "", false
	}
	ip = ip.Unmap()
	// Nothing that designates the local network itself rather than one
	// remote party: blocking it would cut the client's own traffic.
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast() ||
		ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return "", false
	}
	return ip.String(), true
}

func checkAccount(v string) (string, bool) {
	if v == "" || len(v) > 256 || !utf8.ValidString(v) || strings.TrimSpace(v) != v || !printable(v) {
		return "", false
	}
	return v, true
}

func checkHost(v string) (string, bool) {
	n, err := policy.NormalizeTarget(v)
	if err != nil || strings.Contains(n, "/") {
		return "", false
	}
	return n, true
}

// checkDomain accepts a DNS name of at least two labels, lower case, without
// wildcard; a public suffix alone is refused by the protected list, not here.
func checkDomain(v string) (string, bool) {
	d := strings.TrimSuffix(strings.ToLower(v), ".")
	if len(d) > 253 || !strings.Contains(d, ".") {
		return "", false
	}
	for _, l := range strings.Split(d, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", false
		}
		for _, c := range l {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", false
			}
		}
	}
	return d, true
}
