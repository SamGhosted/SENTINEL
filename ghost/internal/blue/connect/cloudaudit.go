// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"time"
)

// cloudAudit is a neutral cloud audit record: who (actor) did what (action)
// to which resource, with which result. Azure activity logs, GCP audit logs
// and similar sources are mapped to it by a forwarder; AWS CloudTrail is
// read natively (adaptCloudTrail).
type cloudAudit struct {
	ID       string `json:"id"`
	Time     string `json:"time"`
	Tenant   string `json:"tenant"` // account, subscription or project: the host
	Actor    string `json:"actor"`
	Action   string `json:"action"`
	Resource string `json:"resource"`
	Result   string `json:"result"` // success, failure (or vendor words)
	SrcIP    string `json:"src_ip"`
	Service  string `json:"service"`
	Message  string `json:"message"`
}

// adaptCloudAudit maps one neutral cloud audit record. Anything that is not
// a login is a generic cloud event: GHOST's rules decide what matters.
func adaptCloudAudit(raw []byte, c Context) ([]byte, bool) {
	var r cloudAudit
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&r); err != nil || r.Tenant == "" || r.Action == "" {
		return nil, false
	}
	t := c.Now
	if r.Time != "" {
		v, err := time.Parse(time.RFC3339Nano, r.Time)
		if err != nil {
			return nil, false
		}
		t = v
	}
	act := token(r.Action)
	e := v1{Time: stamp(t), Kind: "other", Action: "cloud.api.call", Host: strings.ToLower(strings.TrimSpace(r.Tenant)),
		User: field(r.Actor), Process: field(r.Service), Message: message(r.Message),
		Attrs: map[string]string{"event": act, "resource": field(r.Resource)}}
	if strings.Contains(act, "login") || strings.Contains(act, "signin") || strings.Contains(act, "sign-in") {
		e.Kind, e.Action = "auth", "login"
	}
	switch strings.ToLower(strings.TrimSpace(r.Result)) {
	case "success", "succeeded", "ok", "allowed":
		e.Outcome = "success"
	case "failure", "failed", "denied", "error":
		e.Outcome = "failure"
	default:
		e.Outcome = "unknown"
	}
	if a, err := netip.ParseAddr(strings.TrimSpace(r.SrcIP)); err == nil {
		e.SrcIP = a.String()
	}
	if len(r.ID) <= 120 && r.ID != "" && !strings.ContainsAny(r.ID, " \t\n") {
		e.ID = "cloud-" + r.ID
	}
	for k, v := range e.Attrs {
		if v == "" {
			delete(e.Attrs, k)
		}
	}
	return e.marshal()
}
