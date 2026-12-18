// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"
)

// cloudTrail is the subset GHOST reads from an AWS CloudTrail record (one
// record per line, as exported by a forwarder).
type cloudTrail struct {
	EventTime        string `json:"eventTime"`
	EventName        string `json:"eventName"`
	EventSource      string `json:"eventSource"`
	SourceIPAddress  string `json:"sourceIPAddress"`
	RecipientAccount string `json:"recipientAccountId"`
	ErrorCode        string `json:"errorCode"`
	EventID          string `json:"eventID"`
	UserIdentity     struct {
		Type     string `json:"type"`
		UserName string `json:"userName"`
		ARN      string `json:"arn"`
	} `json:"userIdentity"`
	ResponseElements map[string]any `json:"responseElements"`
	RequestParams    map[string]any `json:"requestParameters"`
}

// adaptCloudTrail maps console logins, user and permission changes, and
// the stopping or deletion of the audit trail. The host is the cloud
// account: declare it as a cloud_account asset of the mandate.
func adaptCloudTrail(raw []byte, c Context) ([]byte, bool) {
	var r cloudTrail
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&r); err != nil || r.EventName == "" || r.RecipientAccount == "" {
		return nil, false
	}
	t, err := time.Parse(time.RFC3339, r.EventTime)
	if err != nil {
		return nil, false
	}
	user := r.UserIdentity.UserName
	if user == "" {
		user = r.UserIdentity.ARN
	}
	e := v1{Time: stamp(t), Host: r.RecipientAccount, User: field(user), Process: field(r.EventSource),
		Attrs: map[string]string{"event": token(r.EventName), "identity_type": token(r.UserIdentity.Type)}}
	if ip := r.SourceIPAddress; ip != "" && !strings.Contains(ip, ".amazonaws.com") {
		e.SrcIP = ip
	}
	if len(r.EventID) <= 128 && !strings.ContainsAny(r.EventID, " \t\n") {
		e.ID = r.EventID
	}
	outcome := "success"
	if r.ErrorCode != "" {
		outcome = "failure"
		e.Attrs["error"] = token(r.ErrorCode)
	}
	str := func(m map[string]any, k string) string { v, _ := m[k].(string); return v }
	switch r.EventName {
	case "ConsoleLogin":
		e.Kind, e.Action = "auth", "login"
		if str(r.ResponseElements, "ConsoleLogin") == "Failure" {
			outcome = "failure"
		}
	case "StopLogging", "DeleteTrail":
		e.Kind, e.Action = "config", "audit.log.cleared"
		if r.EventName == "StopLogging" {
			e.Action = "audit.policy.disabled"
		}
	case "CreateUser":
		e.Kind, e.Action = "config", "account.create"
		e.Attrs["target_user"] = field(str(r.RequestParams, "userName"))
	case "AddUserToGroup":
		e.Kind, e.Action = "config", "group.member.add"
		e.Attrs["target_user"] = field(str(r.RequestParams, "userName"))
		e.Attrs["group"] = field(strings.ToLower(str(r.RequestParams, "groupName")))
	case "AttachUserPolicy", "AttachGroupPolicy", "AttachRolePolicy":
		e.Kind, e.Action = "config", "policy.attach"
		if strings.HasSuffix(str(r.RequestParams, "policyArn"), "/AdministratorAccess") {
			// Granting full administration is a privileged group change.
			e.Action = "group.member.add"
			e.Attrs["group"] = "administrators"
		}
	default:
		e.Kind, e.Action = "other", "cloud.api.call"
	}
	e.Outcome = outcome
	for k, v := range e.Attrs {
		if v == "" || v == "unknown" {
			delete(e.Attrs, k)
		}
	}
	return e.marshal()
}
