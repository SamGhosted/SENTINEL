// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/connsdk"
)

// Microsoft connectors (B10, E12 part 1): Entra ID sign-ins, directory
// audit and risk detections, Microsoft 365 mailbox forwarding rules and
// OAuth consents, Defender alerts, read through Microsoft Graph with an
// application registration granted read-only permissions. Each resource
// is one SDK connector (checkpoint, quota, backoff, health).

// Provider is a REST API family read by APISource.
type Provider string

// Providers.
const (
	ProviderGraph Provider = "msgraph"    // Microsoft Graph (Entra ID, Microsoft 365, Defender)
	ProviderAzure Provider = "azure"      // Azure Resource Manager (activity log, Defender for Cloud)
	ProviderK8s   Provider = "kubernetes" // Kubernetes API server (inventory)
)

// GraphResource is one REST collection read as events.
type GraphResource struct {
	Provider    Provider
	Name        string // connector name
	Path        string // collection, relative to the base; {sub} is the Azure subscription
	TimeField   string // the record's time, used for the incremental filter
	Query       string // fixed query (api-version, limit)
	Permissions []string
	adapt       Adapter
}

// GraphResources are the collections GHOST reads.
var GraphResources = map[string]GraphResource{
	"entra-signins": {Provider: ProviderGraph, Name: "entra-signins", Path: "/v1.0/auditLogs/signIns", TimeField: "createdDateTime",
		Permissions: []string{"AuditLog.Read.All", "Directory.Read.All"}, adapt: adaptSignIn},
	"entra-audit": {Provider: ProviderGraph, Name: "entra-audit", Path: "/v1.0/auditLogs/directoryAudits", TimeField: "activityDateTime",
		Permissions: []string{"AuditLog.Read.All"}, adapt: adaptDirectoryAudit},
	"entra-risk": {Provider: ProviderGraph, Name: "entra-risk", Path: "/v1.0/identityProtection/riskDetections", TimeField: "detectedDateTime",
		Permissions: []string{"IdentityRiskEvent.Read.All"}, adapt: adaptRisk},
	"m365-consents": {Provider: ProviderGraph, Name: "m365-consents", Path: "/v1.0/oauth2PermissionGrants",
		Permissions: []string{"Directory.Read.All"}, adapt: adaptConsent},
	"defender-alerts": {Provider: ProviderGraph, Name: "defender-alerts", Path: "/v1.0/security/alerts_v2", TimeField: "lastUpdateDateTime",
		Permissions: []string{"SecurityAlert.Read.All"}, adapt: adaptDefenderAlert},
	"azure-activity": {Provider: ProviderAzure, Name: "azure-activity", Path: "/subscriptions/{sub}/providers/Microsoft.Insights/eventtypes/management/values",
		TimeField: "eventTimestamp", Query: "api-version=2015-04-01", Permissions: []string{"Reader (subscription)"}, adapt: adaptAzureActivity},
	"azure-defender": {Provider: ProviderAzure, Name: "azure-defender", Path: "/subscriptions/{sub}/providers/Microsoft.Security/alerts",
		Query: "api-version=2022-01-01", Permissions: []string{"Security Reader (subscription)"}, adapt: adaptAzureDefender},
	"k8s-pods": {Provider: ProviderK8s, Name: "k8s-pods", Path: "/api/v1/pods", Query: "limit=500",
		Permissions: []string{"list pods (ClusterRole view)"}, adapt: adaptK8sPod},
	"k8s-nodes": {Provider: ProviderK8s, Name: "k8s-nodes", Path: "/api/v1/nodes", Query: "limit=500",
		Permissions: []string{"list nodes"}, adapt: adaptK8sNode},
}

// GraphConfig configures a REST connector.
type GraphConfig struct {
	Resource string
	// Microsoft: tenant, application (client) ID and secret.
	Tenant   string
	ClientID string
	Secret   string // never journaled nor in errors; Kubernetes: the service account token
	// Subscription is the Azure subscription read.
	Subscription string
	// Base and Login default to Microsoft's public cloud; Base is the API
	// server for Kubernetes.
	Base, Login string
	Client      *http.Client
	// Since bounds the first read (default: 24 hours back).
	Since time.Duration
}

var subRE = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)

// NewGraphSource builds the source for one resource.
func NewGraphSource(id string, gc GraphConfig, cfg connsdk.Config, clock interface{ Now() time.Time }) (*APISource, error) {
	gc, res, err := prepareGraph(gc)
	if err != nil {
		return nil, err
	}
	f := &graphFetcher{gc: gc, res: res, now: clock.Now}
	d := connsdk.Descriptor{Name: res.Name, APIVersion: string(res.Provider), Permissions: res.Permissions,
		Contract: connsdk.Contract{IDField: idField(res.Provider)}}
	return NewAPISource(id, d, f, res.adapt, cfg, clockAdapter{clock})
}

func prepareGraph(gc GraphConfig) (GraphConfig, GraphResource, error) {
	fail := func(err error) (GraphConfig, GraphResource, error) { return gc, GraphResource{}, err }
	res, ok := GraphResources[gc.Resource]
	if !ok {
		return fail(fmt.Errorf("connect: unknown API resource %q", gc.Resource))
	}
	switch res.Provider {
	case ProviderK8s:
		if gc.Base == "" || gc.Secret == "" {
			return fail(errors.New("connect: the Kubernetes connector needs the API server URL and a service account token"))
		}
	default:
		if gc.Tenant == "" || gc.ClientID == "" || gc.Secret == "" {
			return fail(errors.New("connect: the Microsoft connector needs a tenant, a client ID and a secret"))
		}
		if res.Provider == ProviderAzure && !subRE.MatchString(gc.Subscription) {
			return fail(errors.New("connect: the Azure connector needs a subscription ID"))
		}
		if gc.Base == "" {
			gc.Base = "https://graph.microsoft.com"
			if res.Provider == ProviderAzure {
				gc.Base = "https://management.azure.com"
			}
		}
		if gc.Login == "" {
			gc.Login = "https://login.microsoftonline.com"
		}
	}
	for _, u := range []string{gc.Base, gc.Login} {
		if u == "" {
			continue
		}
		if pu, err := url.Parse(u); err != nil || (pu.Scheme != "https" && !loopbackHTTP(pu)) {
			return fail(errors.New("connect: API endpoints must be https"))
		}
	}
	if gc.Client == nil {
		gc.Client = &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	if gc.Since <= 0 {
		gc.Since = 24 * time.Hour
	}
	return gc, res, nil
}

func idField(p Provider) string {
	if p == ProviderK8s {
		return "" // identity is metadata.uid + resourceVersion, checked by the adapter
	}
	return "id"
}

type clockAdapter struct{ c interface{ Now() time.Time } }

func (c clockAdapter) Now() time.Time { return c.c.Now() }

func loopbackHTTP(u *url.URL) bool {
	h := u.Hostname()
	return u.Scheme == "http" && (h == "127.0.0.1" || h == "::1" || h == "localhost")
}

type graphFetcher struct {
	gc  GraphConfig
	res GraphResource
	now func() time.Time

	mu      sync.Mutex
	token   string
	expires time.Time
}

// graphCursor: the next page link, or the time already read up to.
type graphCursor struct {
	Next  string `json:"next,omitempty"`
	Since string `json:"since,omitempty"`
}

func (g *graphFetcher) first(since string) string {
	q, _ := url.ParseQuery(g.res.Query)
	if g.res.TimeField != "" {
		switch g.res.Provider {
		case ProviderAzure:
			q.Set("$filter", g.res.TimeField+" ge '"+since+"'")
		default:
			q.Set("$filter", g.res.TimeField+" ge "+since)
			q.Set("$orderby", g.res.TimeField+" asc")
		}
	}
	link := strings.TrimRight(g.gc.Base, "/") + strings.ReplaceAll(g.res.Path, "{sub}", g.gc.Subscription)
	if len(q) > 0 {
		link += "?" + q.Encode()
	}
	return link
}

func (g *graphFetcher) Fetch(ctx context.Context, cursor string) (connsdk.Page, error) {
	var c graphCursor
	if cursor != "" {
		if err := json.Unmarshal([]byte(cursor), &c); err != nil {
			return connsdk.Page{}, &connsdk.PermanentError{Err: errors.New("checkpoint unreadable")}
		}
	}
	link := c.Next
	if link == "" {
		since := c.Since
		if since == "" {
			since = g.now().Add(-g.gc.Since).UTC().Format(time.RFC3339)
		}
		link = g.first(since)
	} else if !strings.HasPrefix(link, strings.TrimRight(g.gc.Base, "/")+"/") {
		// A next link elsewhere than the API would carry the token away.
		return connsdk.Page{}, &connsdk.PermanentError{Err: errors.New("next link outside the API")}
	}
	tok, err := g.accessToken(ctx)
	if err != nil {
		return connsdk.Page{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return connsdk.Page{}, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	resp, err := g.gc.Client.Do(req)
	if err != nil {
		return connsdk.Page{}, errors.New("API unreachable")
	}
	defer func() { _ = resp.Body.Close() }()
	if err := statusErr(resp, string(g.res.Provider)); err != nil {
		if resp.StatusCode == http.StatusUnauthorized && g.res.Provider != ProviderK8s {
			g.mu.Lock()
			g.token = "" // fetch a new token next time
			g.mu.Unlock()
		}
		return connsdk.Page{}, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxPollBody+1))
	if err != nil || len(body) > MaxPollBody {
		return connsdk.Page{}, errors.New("API answer unreadable or too large")
	}
	var page struct {
		Value    []json.RawMessage         `json:"value"`
		Items    []json.RawMessage         `json:"items"`
		NextLink string                    `json:"@odata.nextLink"`
		ARMNext  string                    `json:"nextLink"`
		Metadata struct{ Continue string } `json:"metadata"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		return connsdk.Page{}, errors.New("API: unexpected answer")
	}
	records, nextLink := page.Value, page.NextLink
	switch g.res.Provider {
	case ProviderAzure:
		nextLink = page.ARMNext
	case ProviderK8s:
		records, nextLink = page.Items, ""
		if page.Metadata.Continue != "" {
			q, _ := url.ParseQuery(g.res.Query)
			q.Set("continue", page.Metadata.Continue)
			nextLink = strings.TrimRight(g.gc.Base, "/") + g.res.Path + "?" + q.Encode()
		}
	}
	next := graphCursor{Next: nextLink, Since: c.Since}
	// Up to date: the next read starts after the last record seen.
	if nextLink == "" && g.res.TimeField != "" {
		for _, r := range records {
			var m map[string]any
			if json.Unmarshal(r, &m) == nil {
				if t, ok := m[g.res.TimeField].(string); ok && t > next.Since {
					next.Since = t
				}
			}
		}
	}
	nb, _ := json.Marshal(next)
	return connsdk.Page{Records: records, Next: string(nb), More: nextLink != ""}, nil
}

// statusErr maps an HTTP status: quota (429, 503 with Retry-After),
// permanent (401 after a fresh token, 403: missing permission), other.
func statusErr(resp *http.Response, what string) error {
	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		ra, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		return &connsdk.QuotaError{RetryAfter: time.Duration(ra) * time.Second}
	case http.StatusForbidden:
		return &connsdk.PermanentError{Err: fmt.Errorf("%s: permission missing (403): grant the read-only permissions listed for this connector", what)}
	}
	return fmt.Errorf("%s: status %d", what, resp.StatusCode)
}

// accessToken gets an application token (client credentials), cached
// until a minute before it expires.
func (g *graphFetcher) accessToken(ctx context.Context) (string, error) {
	if g.res.Provider == ProviderK8s {
		return g.gc.Secret, nil // service account token
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.token != "" && g.now().Before(g.expires) {
		return g.token, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {g.gc.ClientID}, "client_secret": {g.gc.Secret},
		"scope": {scopeOf(g.res.Provider, g.gc.Base)}}
	u := strings.TrimRight(g.gc.Login, "/") + "/" + url.PathEscape(g.gc.Tenant) + "/oauth2/v2.0/token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := g.gc.Client.Do(req)
	if err != nil {
		return "", errors.New("microsoft sign-in unreachable")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized {
		return "", &connsdk.PermanentError{Err: errors.New("microsoft sign-in refused the application (tenant, client ID or secret)")}
	}
	if err := statusErr(resp, "Microsoft sign-in"); err != nil {
		return "", err
	}
	var t struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&t); err != nil || t.AccessToken == "" {
		return "", errors.New("microsoft sign-in: unexpected answer")
	}
	g.token, g.expires = t.AccessToken, g.now().Add(time.Duration(t.ExpiresIn)*time.Second-time.Minute)
	return g.token, nil
}

// Adapters: Graph records to GHOST v1.

func graphTime(s string, c Context) string {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return stamp(t)
	}
	return stamp(c.Now)
}

func adaptSignIn(raw []byte, c Context) ([]byte, bool) {
	var r struct {
		ID, CreatedDateTime, UserPrincipalName, IPAddress, AppDisplayName, ClientAppUsed string
		RiskLevelDuringSignIn, ConditionalAccessStatus                                   string
		Status                                                                           struct {
			ErrorCode     int
			FailureReason string
		}
		Location struct{ City, CountryOrRegion string }
	}
	if json.Unmarshal(raw, &r) != nil || r.ID == "" {
		return nil, false
	}
	outcome := "success"
	if r.Status.ErrorCode != 0 {
		outcome = "failure"
	}
	e := v1{ID: "entra-" + r.ID, Time: graphTime(r.CreatedDateTime, c), Kind: "auth", Action: "cloud.signin", Outcome: outcome,
		Host: "entra-id", User: field(strings.ToLower(r.UserPrincipalName)), SrcIP: r.IPAddress,
		Message: message(r.Status.FailureReason), Attrs: map[string]string{"app": field(r.AppDisplayName), "client": field(r.ClientAppUsed),
			"risk": token(r.RiskLevelDuringSignIn), "conditional_access": token(r.ConditionalAccessStatus), "country": field(r.Location.CountryOrRegion)}}
	if r.Status.ErrorCode != 0 {
		e.Attrs["error_code"] = strconv.Itoa(r.Status.ErrorCode)
	}
	return e.marshal()
}

func adaptDirectoryAudit(raw []byte, c Context) ([]byte, bool) {
	var r struct {
		ID, ActivityDateTime, ActivityDisplayName, Category, Result, LoggedByService string
		InitiatedBy                                                                  struct {
			User struct{ UserPrincipalName, IPAddress string }
			App  struct{ DisplayName string }
		}
		TargetResources []struct{ DisplayName, Type string }
	}
	if json.Unmarshal(raw, &r) != nil || r.ID == "" {
		return nil, false
	}
	actor := strings.ToLower(r.InitiatedBy.User.UserPrincipalName)
	if actor == "" {
		actor = "app:" + r.InitiatedBy.App.DisplayName
	}
	outcome := "success"
	if !strings.EqualFold(r.Result, "success") {
		outcome = "failure"
	}
	e := v1{ID: "entra-audit-" + r.ID, Time: graphTime(r.ActivityDateTime, c), Kind: "config", Action: "cloud.directory." + token(r.Category),
		Outcome: outcome, Host: "entra-id", User: field(actor), SrcIP: r.InitiatedBy.User.IPAddress, Message: message(r.ActivityDisplayName),
		Attrs: map[string]string{"activity": field(r.ActivityDisplayName), "service": field(r.LoggedByService)}}
	if len(r.TargetResources) > 0 {
		e.Attrs["target"] = field(r.TargetResources[0].DisplayName)
		e.Attrs["target_type"] = field(r.TargetResources[0].Type)
	}
	return e.marshal()
}

func adaptRisk(raw []byte, c Context) ([]byte, bool) {
	var r struct {
		ID, DetectedDateTime, RiskEventType, RiskLevel, RiskState, UserPrincipalName, IPAddress string
	}
	if json.Unmarshal(raw, &r) != nil || r.ID == "" {
		return nil, false
	}
	e := v1{ID: "entra-risk-" + r.ID, Time: graphTime(r.DetectedDateTime, c), Kind: "auth", Action: "cloud.identity.risk", Outcome: "unknown",
		Host: "entra-id", User: field(strings.ToLower(r.UserPrincipalName)), SrcIP: r.IPAddress, Message: message(r.RiskEventType),
		Attrs: map[string]string{"risk_event": token(r.RiskEventType), "risk_level": token(r.RiskLevel), "risk_state": token(r.RiskState)}}
	return e.marshal()
}

func adaptConsent(raw []byte, c Context) ([]byte, bool) {
	var r struct{ ID, ClientID, ConsentType, PrincipalID, ResourceID, Scope string }
	if json.Unmarshal(raw, &r) != nil || r.ID == "" {
		return nil, false
	}
	e := v1{ID: "m365-consent-" + r.ID, Time: stamp(c.Now), Kind: "config", Action: "cloud.oauth.consent", Outcome: "success",
		Host: "microsoft-365", User: field(r.PrincipalID), Message: message("consent " + r.Scope),
		Attrs: map[string]string{"client_id": field(r.ClientID), "consent_type": token(r.ConsentType), "scope": field(r.Scope), "resource": field(r.ResourceID)}}
	if r.ConsentType == "AllPrincipals" {
		e.Attrs["tenant_wide"] = "true"
	}
	return e.marshal()
}

func adaptDefenderAlert(raw []byte, c Context) ([]byte, bool) {
	var r struct {
		ID, LastUpdateDateTime, Title, Severity, Status, Category, ServiceSource string
		Evidence                                                                 []struct {
			DeviceDNSName string `json:"deviceDnsName"`
			UserAccount   struct{ UserPrincipalName string }
			ODataType     string `json:"@odata.type"`
		}
	}
	if json.Unmarshal(raw, &r) != nil || r.ID == "" {
		return nil, false
	}
	host := "defender"
	user := ""
	for _, ev := range r.Evidence {
		if ev.DeviceDNSName != "" && host == "defender" {
			host = strings.ToLower(ev.DeviceDNSName)
		}
		if ev.UserAccount.UserPrincipalName != "" && user == "" {
			user = strings.ToLower(ev.UserAccount.UserPrincipalName)
		}
	}
	e := v1{ID: "defender-" + r.ID, Time: graphTime(r.LastUpdateDateTime, c), Kind: "system", Action: "edr.detection", Outcome: "unknown",
		Host: host, User: field(user), Message: message(r.Title),
		Attrs: map[string]string{"edr_detection": field(r.Title), "edr_severity": token(r.Severity), "status": token(r.Status),
			"category": field(r.Category), "source": field(r.ServiceSource)}}
	return e.marshal()
}

// ForwardingRules lists the inbox rules of a mailbox that forward or
// redirect mail (a classic sign of a compromised mailbox), read with
// MailboxSettings.Read: one event per such rule.
func ForwardingRules(raw []byte, mailbox string, now time.Time) ([][]byte, error) {
	var page struct {
		Value []struct {
			ID, DisplayName string
			IsEnabled       bool
			Actions         struct {
				ForwardTo, RedirectTo, ForwardAsAttachmentTo []struct {
					EmailAddress struct{ Address string }
				}
			}
		}
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		return nil, err
	}
	var out [][]byte
	for _, r := range page.Value {
		var to []string
		for _, l := range [][]struct {
			EmailAddress struct{ Address string }
		}{r.Actions.ForwardTo, r.Actions.RedirectTo, r.Actions.ForwardAsAttachmentTo} {
			for _, a := range l {
				to = append(to, strings.ToLower(a.EmailAddress.Address))
			}
		}
		if len(to) == 0 || !r.IsEnabled {
			continue
		}
		external := "false"
		dom := mailbox[strings.LastIndexByte(mailbox, '@')+1:]
		for _, t := range to {
			if !strings.HasSuffix(t, "@"+dom) {
				external = "true"
			}
		}
		e := v1{ID: "m365-rule-" + r.ID, Time: stamp(now), Kind: "config", Action: "mail.forwarding.rule", Outcome: "success",
			Host: "microsoft-365", User: field(strings.ToLower(mailbox)), Message: message(r.DisplayName),
			Attrs: map[string]string{"forward_to": field(strings.Join(to, ",")), "external": external}}
		if b, ok := e.marshal(); ok {
			out = append(out, b)
		}
	}
	return out, nil
}

func scopeOf(p Provider, base string) string {
	return strings.TrimRight(base, "/") + "/.default"
}

// NewAPIFromSpec builds a REST API connector from its configuration. With
// an empty stateDir it only checks the configuration.
func NewAPIFromSpec(s Spec, stateDir string, clock interface{ Now() time.Time }) (*APISource, error) {
	gc := GraphConfig{Resource: s.Resource, Tenant: s.Tenant, ClientID: s.ClientID, Secret: s.Token, Subscription: s.Subscription, Base: s.URL}
	if s.CAFile != "" {
		pem, err := os.ReadFile(s.CAFile)
		if err != nil {
			return nil, errors.New("connect: the API CA file is unreadable")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("connect: the API CA file holds no certificate")
		}
		gc.Client = &http.Client{Timeout: 60 * time.Second,
			Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	if stateDir == "" {
		_, _, err := prepareGraph(gc) // configuration check only
		return nil, err
	}
	return NewGraphSource(s.Source, gc, connsdk.Config{StateDir: stateDir, Idle: s.Interval}, clock)
}
