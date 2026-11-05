package respond

import (
	"crypto/sha256"
	"encoding/hex"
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
		},
		Justification: fmt.Sprintf("blue alert %s: rule %s, severity %s", a.ID, a.Rule, a.Severity),
		CreatedAt:     now.UTC().Truncate(time.Second),
	}, planned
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
