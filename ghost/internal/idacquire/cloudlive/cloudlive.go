// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package cloudlive reads identities and rights from Microsoft Entra ID,
// Azure and AWS, read only, and produces the ghost.idacquire.cloud.v1
// inventory that idacquire normalizes (B44).
//
// Entra ID and Azure are read with HTTP GET only, with an access token the
// client provides for a read-only application (no token is requested or
// stored here). AWS is read from the output of the client's own
// "aws iam get-account-authorization-details" (a read-only call), so no
// request signing is written here.
package cloudlive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// MaxObjects bounds an inventory: a larger tenant is refused rather than
// read in part.
const MaxObjects = 50000

// Inventory is the ghost.idacquire.cloud.v1 document.
type Inventory struct {
	Format          string       `json:"format"`
	Principals      []Principal  `json:"principals"`
	Roles           []Role       `json:"roles"`
	Assets          []Asset      `json:"assets,omitempty"`
	Memberships     []Membership `json:"memberships,omitempty"`
	Assignments     []Assignment `json:"assignments,omitempty"`
	RoleGrants      []Grant      `json:"role_grants,omitempty"`
	RoleAssumptions []Assumption `json:"role_assumptions,omitempty"`
}

type (
	Principal struct {
		ID    string `json:"id"`
		Kind  string `json:"kind"`
		Name  string `json:"name,omitempty"`
		Entry bool   `json:"entry,omitempty"`
	}
	Role struct {
		ID   string `json:"id"`
		Name string `json:"name,omitempty"`
	}
	Asset struct {
		ID       string `json:"id"`
		Name     string `json:"name,omitempty"`
		Critical bool   `json:"critical,omitempty"`
	}
	Membership struct {
		Member string `json:"member"`
		Group  string `json:"group"`
	}
	Assignment struct {
		Principal string `json:"principal"`
		Role      string `json:"role"`
	}
	Grant struct {
		Role  string `json:"role"`
		Asset string `json:"asset"`
	}
	Assumption struct {
		Role      string `json:"role"`
		CanAssume string `json:"can_assume"`
	}
)

func newInventory() *Inventory { return &Inventory{Format: "ghost.idacquire.cloud.v1"} }

func (in *Inventory) size() int {
	return len(in.Principals) + len(in.Roles) + len(in.Assets) + len(in.Memberships) + len(in.Assignments) + len(in.RoleGrants) + len(in.RoleAssumptions)
}

// reader issues GET requests to one base URL with a bearer token.
type reader struct {
	client *http.Client
	base   *url.URL
	token  string
	calls  int
}

func newReader(client *http.Client, base, token string) (*reader, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("cloudlive: base URL must be https")
	}
	if token == "" {
		return nil, errors.New("cloudlive: an access token is required")
	}
	if client == nil {
		client = http.DefaultClient
	}
	return &reader{client: client, base: u, token: token}, nil
}

// get reads one page; next links must stay on the same host (a link to
// another host is refused, never followed with the token).
func (r *reader) get(ctx context.Context, ref string, out any) error {
	u, err := r.base.Parse(ref)
	if err != nil || u.Host != r.base.Host || u.Scheme != "https" {
		return fmt.Errorf("cloudlive: refusing link outside %s", r.base.Host)
	}
	r.calls++
	if r.calls > 5000 {
		return errors.New("cloudlive: too many pages")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+r.token)
	req.Header.Set("Accept", "application/json")
	resp, err := r.client.Do(req) // #nosec G704 -- host pinned to the configured base
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("cloudlive: GET %s: %s", u.Path, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(out)
}

// pages follows OData/ARM paging ("@odata.nextLink" or "nextLink").
func pages[T any](ctx context.Context, r *reader, ref string, each func(T) error) error {
	for ref != "" {
		var p struct {
			Value    []T    `json:"value"`
			OData    string `json:"@odata.nextLink"`
			NextLink string `json:"nextLink"`
		}
		if err := r.get(ctx, ref, &p); err != nil {
			return err
		}
		for _, v := range p.Value {
			if err := each(v); err != nil {
				return err
			}
		}
		ref = p.OData
		if ref == "" {
			ref = p.NextLink
		}
	}
	return nil
}

func capErr(in *Inventory) error {
	if in.size() > MaxObjects {
		return fmt.Errorf("cloudlive: more than %d objects, refused rather than read in part", MaxObjects)
	}
	return nil
}

type graphObject struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
	UPN         string `json:"userPrincipalName"`
	Type        string `json:"@odata.type"`
	Enabled     *bool  `json:"accountEnabled"`
	RoleTmpl    string `json:"roleTemplateId"`
}

// privilegedEntra are directory roles treated as controlling the tenant.
var privilegedEntra = map[string]bool{"Global Administrator": true, "Privileged Role Administrator": true, "Application Administrator": true, "Cloud Application Administrator": true}

// Entra reads users, groups, service principals, group memberships and
// directory role holders from Microsoft Graph (base normally
// https://graph.microsoft.com).
func Entra(ctx context.Context, client *http.Client, base, token string) (*Inventory, error) {
	r, err := newReader(client, base, token)
	if err != nil {
		return nil, err
	}
	in := newInventory()
	in.Assets = append(in.Assets, Asset{ID: "entra:tenant", Name: "Locataire Entra ID", Critical: true})
	add := func(kind string) func(graphObject) error {
		return func(o graphObject) error {
			name := o.DisplayName
			if o.UPN != "" {
				name = o.UPN
			}
			in.Principals = append(in.Principals, Principal{ID: "entra:" + o.ID, Kind: kind, Name: name})
			return capErr(in)
		}
	}
	if err := pages(ctx, r, "/v1.0/users?$select=id,displayName,userPrincipalName,accountEnabled", add("user")); err != nil {
		return nil, err
	}
	var groups []string
	if err := pages(ctx, r, "/v1.0/groups?$select=id,displayName", func(o graphObject) error {
		groups = append(groups, o.ID)
		return add("group")(o)
	}); err != nil {
		return nil, err
	}
	if err := pages(ctx, r, "/v1.0/servicePrincipals?$select=id,displayName", add("service")); err != nil {
		return nil, err
	}
	for _, g := range groups {
		if err := pages(ctx, r, "/v1.0/groups/"+url.PathEscape(g)+"/members?$select=id", func(o graphObject) error {
			in.Memberships = append(in.Memberships, Membership{Member: "entra:" + o.ID, Group: "entra:" + g})
			return capErr(in)
		}); err != nil {
			return nil, err
		}
	}
	var roles []graphObject
	if err := pages(ctx, r, "/v1.0/directoryRoles", func(o graphObject) error { roles = append(roles, o); return nil }); err != nil {
		return nil, err
	}
	for _, ro := range roles {
		id := "entra-role:" + ro.ID
		in.Roles = append(in.Roles, Role{ID: id, Name: ro.DisplayName})
		if privilegedEntra[ro.DisplayName] {
			in.RoleGrants = append(in.RoleGrants, Grant{Role: id, Asset: "entra:tenant"})
		}
		if err := pages(ctx, r, "/v1.0/directoryRoles/"+url.PathEscape(ro.ID)+"/members?$select=id", func(o graphObject) error {
			in.Assignments = append(in.Assignments, Assignment{Principal: "entra:" + o.ID, Role: id})
			return capErr(in)
		}); err != nil {
			return nil, err
		}
	}
	return in, capErr(in)
}

// privilegedAzure are built-in Azure roles that control their scope.
var privilegedAzure = map[string]bool{"Owner": true, "Contributor": true, "User Access Administrator": true}

// Azure reads role definitions and role assignments of one subscription
// from Azure Resource Manager (base normally https://management.azure.com).
// Principals are Entra object identifiers ("entra:<id>"), so the two
// inventories join.
func Azure(ctx context.Context, client *http.Client, base, token, subscription string) (*Inventory, error) {
	if subscription == "" || strings.ContainsAny(subscription, "/?#") {
		return nil, errors.New("cloudlive: invalid subscription")
	}
	r, err := newReader(client, base, token)
	if err != nil {
		return nil, err
	}
	in := newInventory()
	scope := "/subscriptions/" + subscription
	in.Assets = append(in.Assets, Asset{ID: "azure:" + subscription, Name: "Abonnement Azure " + subscription, Critical: true})
	names := map[string]string{}
	type def struct {
		ID         string `json:"id"`
		Properties struct {
			RoleName string `json:"roleName"`
		} `json:"properties"`
	}
	if err := pages(ctx, r, scope+"/providers/Microsoft.Authorization/roleDefinitions?api-version=2022-04-01", func(d def) error {
		names[strings.ToLower(d.ID)] = d.Properties.RoleName
		return nil
	}); err != nil {
		return nil, err
	}
	type assign struct {
		Properties struct {
			RoleDefinitionID string `json:"roleDefinitionId"`
			PrincipalID      string `json:"principalId"`
			PrincipalType    string `json:"principalType"`
			Scope            string `json:"scope"`
		} `json:"properties"`
	}
	seenRole, seenP := map[string]bool{}, map[string]bool{}
	kinds := map[string]string{"User": "user", "Group": "group", "ServicePrincipal": "service"}
	if err := pages(ctx, r, scope+"/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01", func(a assign) error {
		p := a.Properties
		rid := "azure-role:" + strings.ToLower(p.RoleDefinitionID)
		name := names[strings.ToLower(p.RoleDefinitionID)]
		if !seenRole[rid] {
			seenRole[rid] = true
			in.Roles = append(in.Roles, Role{ID: rid, Name: name})
			if privilegedAzure[name] {
				in.RoleGrants = append(in.RoleGrants, Grant{Role: rid, Asset: "azure:" + subscription})
			}
		}
		pid := "entra:" + p.PrincipalID
		if k, ok := kinds[p.PrincipalType]; ok && !seenP[pid] {
			seenP[pid] = true
			in.Principals = append(in.Principals, Principal{ID: pid, Kind: k})
		}
		in.Assignments = append(in.Assignments, Assignment{Principal: pid, Role: rid})
		return capErr(in)
	}); err != nil {
		return nil, err
	}
	return in, capErr(in)
}

// AWS converts the JSON output of
// "aws iam get-account-authorization-details" (read-only): users, groups,
// roles, memberships, attached managed policies, and who may assume each
// role. Roles with AdministratorAccess (or an inline "*" on "*") control
// the account.
func AWS(data []byte, account string) (*Inventory, error) {
	var d struct {
		UserDetailList []struct {
			UserName, Arn           string
			GroupList               []string
			AttachedManagedPolicies []awsPolicy
		}
		GroupDetailList []struct {
			GroupName, Arn          string
			AttachedManagedPolicies []awsPolicy
		}
		RoleDetailList []struct {
			RoleName, Arn            string
			AssumeRolePolicyDocument json.RawMessage
			AttachedManagedPolicies  []awsPolicy
			RolePolicyList           []struct{ PolicyDocument json.RawMessage }
		}
	}
	if len(data) > 64<<20 {
		return nil, errors.New("cloudlive: AWS export too large")
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("cloudlive: AWS export unreadable: %w", err)
	}
	if account == "" {
		return nil, errors.New("cloudlive: account is required")
	}
	in := newInventory()
	acct := "aws:" + account
	in.Assets = append(in.Assets, Asset{ID: acct, Name: "Compte AWS " + account, Critical: true})
	policyRoles := map[string]string{}
	policyRole := func(p awsPolicy) string {
		id := "aws-policy:" + p.PolicyArn
		if _, ok := policyRoles[id]; !ok {
			policyRoles[id] = p.PolicyName
			in.Roles = append(in.Roles, Role{ID: id, Name: p.PolicyName})
			if p.PolicyName == "AdministratorAccess" || p.PolicyName == "IAMFullAccess" {
				in.RoleGrants = append(in.RoleGrants, Grant{Role: id, Asset: acct})
			}
		}
		return id
	}
	groupID := map[string]string{}
	for _, g := range d.GroupDetailList {
		groupID[g.GroupName] = g.Arn
		in.Principals = append(in.Principals, Principal{ID: g.Arn, Kind: "group", Name: g.GroupName})
		for _, p := range g.AttachedManagedPolicies {
			in.Assignments = append(in.Assignments, Assignment{Principal: g.Arn, Role: policyRole(p)})
		}
	}
	for _, u := range d.UserDetailList {
		in.Principals = append(in.Principals, Principal{ID: u.Arn, Kind: "user", Name: u.UserName})
		for _, g := range u.GroupList {
			if id, ok := groupID[g]; ok {
				in.Memberships = append(in.Memberships, Membership{Member: u.Arn, Group: id})
			}
		}
		for _, p := range u.AttachedManagedPolicies {
			in.Assignments = append(in.Assignments, Assignment{Principal: u.Arn, Role: policyRole(p)})
		}
	}
	for _, r := range d.RoleDetailList {
		rid := "aws-role:" + r.Arn
		in.Roles = append(in.Roles, Role{ID: rid, Name: r.RoleName})
		for _, p := range r.AttachedManagedPolicies {
			if p.PolicyName == "AdministratorAccess" {
				in.RoleGrants = append(in.RoleGrants, Grant{Role: rid, Asset: acct})
			}
		}
		for _, ip := range r.RolePolicyList {
			if adminDoc(ip.PolicyDocument) {
				in.RoleGrants = append(in.RoleGrants, Grant{Role: rid, Asset: acct})
				break
			}
		}
		for _, who := range trusted(r.AssumeRolePolicyDocument) {
			if strings.HasPrefix(who, "arn:aws:iam::") && strings.Contains(who, ":role/") {
				in.RoleAssumptions = append(in.RoleAssumptions, Assumption{Role: "aws-role:" + who, CanAssume: rid})
			}
		}
		if err := capErr(in); err != nil {
			return nil, err
		}
	}
	return in, nil
}

type awsPolicy struct{ PolicyName, PolicyArn string }

// policyDoc may arrive URL-encoded (IAM API) or as JSON (CLI output).
func policyDoc(raw json.RawMessage) map[string]any {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if dec, err := url.QueryUnescape(s); err == nil {
			raw = json.RawMessage(dec)
		}
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return m
}

func list(v any) []any {
	switch x := v.(type) {
	case []any:
		return x
	case nil:
		return nil
	default:
		return []any{x}
	}
}

func statements(raw json.RawMessage) []map[string]any {
	var out []map[string]any
	for _, s := range list(policyDoc(raw)["Statement"]) {
		if m, ok := s.(map[string]any); ok && m["Effect"] == "Allow" {
			out = append(out, m)
		}
	}
	return out
}

func adminDoc(raw json.RawMessage) bool {
	for _, s := range statements(raw) {
		a, r := list(s["Action"]), list(s["Resource"])
		if len(a) == 1 && a[0] == "*" && len(r) == 1 && r[0] == "*" {
			return true
		}
	}
	return false
}

func trusted(raw json.RawMessage) []string {
	var out []string
	for _, s := range statements(raw) {
		p, _ := s["Principal"].(map[string]any)
		for _, v := range list(p["AWS"]) {
			if str, ok := v.(string); ok {
				out = append(out, str)
			}
		}
	}
	return out
}
