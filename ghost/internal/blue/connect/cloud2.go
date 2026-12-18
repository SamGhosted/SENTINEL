// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Cloud connectors, part 2 (B11): Azure activity log and Defender for
// Cloud (read by API), Kubernetes inventory (read by API) and API audit
// log, AWS GuardDuty findings and AWS Config configuration items (exported
// by EventBridge or S3 to a file a forwarder writes; CloudTrail is
// already read natively).

// File formats added by B11 and B12.
const (
	FormatK8sAudit  Format = "k8saudit"  // Kubernetes API audit event (audit.k8s.io/v1, one per line)
	FormatGuardDuty Format = "guardduty" // AWS GuardDuty finding (as EventBridge delivers it, or the bare finding)
	FormatAWSConfig Format = "awsconfig" // AWS Config configuration item (or its change notification)
)

func ipOf(s string) string {
	if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
		return a.Unmap().String()
	}
	return ""
}

func rfcTime(s string, c Context) string {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return stamp(t)
	}
	return stamp(c.Now)
}

func adaptAzureActivity(raw []byte, c Context) ([]byte, bool) {
	var r struct {
		ID, EventDataID, Caller, CorrelationID, ResourceID, SubscriptionID, EventTimestamp string
		OperationName                                                                      struct{ Value, LocalizedValue string }
		Status                                                                             struct{ Value string }
		Level                                                                              string
		HTTPRequest                                                                        struct {
			ClientIPAddress string `json:"clientIpAddress"`
		} `json:"httpRequest"`
	}
	if json.Unmarshal(raw, &r) != nil || r.EventDataID == "" || r.SubscriptionID == "" {
		return nil, false
	}
	outcome := "unknown"
	switch strings.ToLower(r.Status.Value) {
	case "succeeded", "accepted", "started":
		outcome = "success"
	case "failed":
		outcome = "failure"
	}
	e := v1{ID: "azure-" + r.EventDataID, Time: rfcTime(r.EventTimestamp, c), Kind: "config", Action: "cloud.api.call", Outcome: outcome,
		Host: strings.ToLower(r.SubscriptionID), User: field(strings.ToLower(r.Caller)), SrcIP: ipOf(r.HTTPRequest.ClientIPAddress),
		Message: message(r.OperationName.LocalizedValue),
		Attrs:   map[string]string{"event": token(r.OperationName.Value), "resource": field(r.ResourceID), "level": token(r.Level)}}
	return e.marshal()
}

func adaptAzureDefender(raw []byte, c Context) ([]byte, bool) {
	var r struct {
		ID         string
		Name       string
		Properties struct {
			AlertDisplayName, Severity, Status, CompromisedEntity, TimeGeneratedUtc, AlertType string
			Intent                                                                             string
		}
	}
	if json.Unmarshal(raw, &r) != nil || r.Name == "" {
		return nil, false
	}
	sub := ""
	if p := strings.Split(strings.ToLower(r.ID), "/"); len(p) > 2 && p[1] == "subscriptions" {
		sub = p[2]
	}
	host := strings.ToLower(r.Properties.CompromisedEntity)
	if host == "" {
		host = sub
	}
	if host == "" {
		return nil, false
	}
	e := v1{ID: "azdef-" + r.Name, Time: rfcTime(r.Properties.TimeGeneratedUtc, c), Kind: "system", Action: "edr.detection", Outcome: "unknown",
		Host: field(host), Message: message(r.Properties.AlertDisplayName),
		Attrs: map[string]string{"edr_detection": field(r.Properties.AlertDisplayName), "edr_severity": token(r.Properties.Severity),
			"status": token(r.Properties.Status), "alert_type": field(r.Properties.AlertType), "intent": field(r.Properties.Intent), "subscription": sub}}
	return e.marshal()
}

type k8sMeta struct {
	UID, Name, Namespace, ResourceVersion, CreationTimestamp string
}

func adaptK8sPod(raw []byte, c Context) ([]byte, bool) {
	var r struct {
		Metadata k8sMeta
		Spec     struct {
			NodeName, ServiceAccountName string
			HostNetwork, HostPID         bool
			Containers                   []struct {
				Name, Image     string
				SecurityContext *struct {
					Privileged *bool
				}
			}
		}
		Status struct{ Phase string }
	}
	if json.Unmarshal(raw, &r) != nil || r.Metadata.UID == "" {
		return nil, false
	}
	priv := false
	var images []string
	for _, ct := range r.Spec.Containers {
		images = append(images, ct.Image)
		if ct.SecurityContext != nil && ct.SecurityContext.Privileged != nil && *ct.SecurityContext.Privileged {
			priv = true
		}
	}
	host := r.Spec.NodeName
	if host == "" {
		host = "kubernetes"
	}
	e := v1{ID: "k8s-pod-" + r.Metadata.UID + "-" + r.Metadata.ResourceVersion, Time: stamp(c.Now), Kind: "config", Action: "k8s.inventory.pod",
		Outcome: "success", Host: field(strings.ToLower(host)), User: field(r.Spec.ServiceAccountName),
		Message: message(r.Metadata.Namespace + "/" + r.Metadata.Name),
		Attrs: map[string]string{"namespace": field(r.Metadata.Namespace), "pod": field(r.Metadata.Name), "images": field(strings.Join(images, ",")),
			"phase": token(r.Status.Phase), "privileged": strconv.FormatBool(priv), "host_network": strconv.FormatBool(r.Spec.HostNetwork),
			"host_pid": strconv.FormatBool(r.Spec.HostPID)}}
	return e.marshal()
}

func adaptK8sNode(raw []byte, c Context) ([]byte, bool) {
	var r struct {
		Metadata k8sMeta
		Status   struct {
			NodeInfo  struct{ KubeletVersion, OSImage, KernelVersion, ContainerRuntimeVersion string }
			Addresses []struct{ Type, Address string }
		}
	}
	if json.Unmarshal(raw, &r) != nil || r.Metadata.UID == "" || r.Metadata.Name == "" {
		return nil, false
	}
	e := v1{ID: "k8s-node-" + r.Metadata.UID + "-" + r.Metadata.ResourceVersion, Time: stamp(c.Now), Kind: "config", Action: "k8s.inventory.node",
		Outcome: "success", Host: field(strings.ToLower(r.Metadata.Name)), Message: message("node " + r.Metadata.Name),
		Attrs: map[string]string{"kubelet": field(r.Status.NodeInfo.KubeletVersion), "os": field(r.Status.NodeInfo.OSImage),
			"kernel": field(r.Status.NodeInfo.KernelVersion), "runtime": field(r.Status.NodeInfo.ContainerRuntimeVersion)}}
	for _, a := range r.Status.Addresses {
		if a.Type == "InternalIP" {
			e.SrcIP = ipOf(a.Address)
		}
	}
	return e.marshal()
}

// adaptK8sAudit maps a Kubernetes API audit event. The host is the
// cluster, given by the file's host= setting (an audit event does not
// name its cluster).
func adaptK8sAudit(raw []byte, c Context) ([]byte, bool) {
	var r struct {
		Kind, AuditID, Stage, Verb, RequestURI string
		User                                   struct{ Username string }
		ImpersonatedUser                       *struct{ Username string }
		SourceIPs                              []string
		ObjectRef                              struct{ Resource, Namespace, Name, Subresource string }
		ResponseStatus                         struct{ Code int }
		StageTimestamp                         string
	}
	if json.Unmarshal(raw, &r) != nil || r.Kind != "Event" || r.AuditID == "" || c.Host == "" {
		return nil, false
	}
	if r.Stage != "" && r.Stage != "ResponseComplete" && r.Stage != "Panic" {
		return nil, false // one event per request
	}
	outcome := "unknown"
	switch {
	case r.ResponseStatus.Code >= 200 && r.ResponseStatus.Code < 400:
		outcome = "success"
	case r.ResponseStatus.Code >= 400:
		outcome = "failure"
	}
	kind := "config"
	if r.Verb == "get" || r.Verb == "list" || r.Verb == "watch" {
		kind = "other"
	}
	res := r.ObjectRef.Resource
	if r.ObjectRef.Subresource != "" {
		res += "/" + r.ObjectRef.Subresource // pods/exec, pods/attach…
	}
	e := v1{ID: "k8s-audit-" + r.AuditID, Time: rfcTime(r.StageTimestamp, c), Kind: kind, Action: "k8s.api." + token(r.Verb), Outcome: outcome,
		Host: c.Host, User: field(r.User.Username), Message: message(r.Verb + " " + r.RequestURI),
		Attrs: map[string]string{"resource": field(res), "namespace": field(r.ObjectRef.Namespace), "name": field(r.ObjectRef.Name),
			"status": strconv.Itoa(r.ResponseStatus.Code)}}
	if len(r.SourceIPs) > 0 {
		e.SrcIP = ipOf(r.SourceIPs[0])
	}
	if r.ImpersonatedUser != nil {
		e.Attrs["impersonated"] = field(r.ImpersonatedUser.Username)
	}
	return e.marshal()
}

// adaptGuardDuty maps a GuardDuty finding, bare or inside an EventBridge
// envelope ("detail").
func adaptGuardDuty(raw []byte, c Context) ([]byte, bool) {
	type finding struct {
		ID, AccountID, Type, Title, UpdatedAt, Region string
		Severity                                      float64
		Resource                                      struct {
			InstanceDetails  struct{ InstanceID string } `json:"instanceDetails"`
			AccessKeyDetails struct{ UserName string }   `json:"accessKeyDetails"`
		}
		Service struct {
			Action struct {
				NetworkConnectionAction struct {
					RemoteIPDetails struct{ IPAddressV4 string } `json:"remoteIpDetails"`
				} `json:"networkConnectionAction"`
				AWSAPICallAction struct {
					RemoteIPDetails struct{ IPAddressV4 string } `json:"remoteIpDetails"`
				} `json:"awsApiCallAction"`
			}
		}
	}
	var env struct {
		Detail *finding `json:"detail"`
	}
	var f finding
	if json.Unmarshal(raw, &env) == nil && env.Detail != nil {
		f = *env.Detail
	} else if json.Unmarshal(raw, &f) != nil {
		return nil, false
	}
	if f.ID == "" || f.AccountID == "" || f.Type == "" {
		return nil, false
	}
	sev := "low"
	switch {
	case f.Severity >= 7:
		sev = "high"
	case f.Severity >= 4:
		sev = "medium"
	}
	host := f.AccountID
	if f.Resource.InstanceDetails.InstanceID != "" {
		host = f.Resource.InstanceDetails.InstanceID
	}
	src := f.Service.Action.NetworkConnectionAction.RemoteIPDetails.IPAddressV4
	if src == "" {
		src = f.Service.Action.AWSAPICallAction.RemoteIPDetails.IPAddressV4
	}
	e := v1{ID: "guardduty-" + f.ID, Time: rfcTime(f.UpdatedAt, c), Kind: "system", Action: "edr.detection", Outcome: "unknown",
		Host: field(strings.ToLower(host)), User: field(f.Resource.AccessKeyDetails.UserName), SrcIP: ipOf(src), Message: message(f.Title),
		Attrs: map[string]string{"edr_detection": field(f.Type), "edr_severity": sev, "account": field(f.AccountID), "region": field(f.Region)}}
	return e.marshal()
}

// adaptAWSConfig maps an AWS Config configuration item (or the
// "configurationItem" of a change notification).
func adaptAWSConfig(raw []byte, c Context) ([]byte, bool) {
	type item struct {
		AWSAccountID                 string `json:"awsAccountId"`
		ResourceType, ResourceID     string
		ConfigurationItemCaptureTime string
		ConfigurationItemStatus      string
		ConfigurationStateID         json.Number
		AWSRegion                    string `json:"awsRegion"`
	}
	var env struct {
		ConfigurationItem *item `json:"configurationItem"`
		Detail            *struct {
			ConfigurationItem *item `json:"configurationItem"`
		} `json:"detail"`
	}
	var it item
	_ = json.Unmarshal(raw, &env)
	switch {
	case env.ConfigurationItem != nil:
		it = *env.ConfigurationItem
	case env.Detail != nil && env.Detail.ConfigurationItem != nil:
		it = *env.Detail.ConfigurationItem
	default:
		if json.Unmarshal(raw, &it) != nil {
			return nil, false
		}
	}
	if it.AWSAccountID == "" || it.ResourceType == "" || it.ResourceID == "" {
		return nil, false
	}
	e := v1{ID: "awsconfig-" + it.ResourceID + "-" + it.ConfigurationStateID.String(), Time: rfcTime(it.ConfigurationItemCaptureTime, c),
		Kind: "config", Action: "cloud.config.change", Outcome: "success", Host: it.AWSAccountID,
		Message: message(it.ResourceType + " " + it.ResourceID + " " + it.ConfigurationItemStatus),
		Attrs: map[string]string{"resource_type": field(it.ResourceType), "resource": field(it.ResourceID),
			"status": token(it.ConfigurationItemStatus), "region": field(it.AWSRegion)}}
	return e.marshal()
}
