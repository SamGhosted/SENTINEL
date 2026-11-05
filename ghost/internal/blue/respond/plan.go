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

// plan builds the request of one playbook entry for one alert. It reports
// false when the response does not apply (the alert is not about the
// entity the action needs, or the entity value is not usable).
func plan(s Settings, p Play, prop Proposal, a detect.Alert, now time.Time) (model.ActionRequest, bool) {
	if a.Entity.Kind != prop.Subject || a.MandateID == "" {
		return model.ActionRequest{}, false
	}
	subject, ok := checkSubject(prop, a.Entity.Value)
	if !ok {
		return model.ActionRequest{}, false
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
	}, true
}

// checkSubject validates and normalizes the entity value for an action. The
// value was validated at collection; it is checked again here because it
// becomes a parameter of an action on a system.
func checkSubject(p Proposal, v string) (string, bool) {
	switch p.Param {
	case "address":
		ip, err := netip.ParseAddr(v)
		if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() {
			return "", false
		}
		return ip.Unmap().String(), true
	case "account":
		if v == "" || len(v) > 256 || !utf8.ValidString(v) {
			return "", false
		}
		for _, r := range v {
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
				return "", false
			}
		}
		return v, true
	case "host":
		n, err := policy.NormalizeTarget(v)
		if err != nil || strings.Contains(n, "/") {
			return "", false
		}
		return n, true
	}
	return "", false
}
