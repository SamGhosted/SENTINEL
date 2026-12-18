// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cloudlive

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/idacquire"
)

func fake(t *testing.T, routes map[string]string) *httptest.Server {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("non-GET %s", r.Method)
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		body, ok := routes[r.URL.Path+"?"+r.URL.RawQuery]
		if !ok {
			body, ok = routes[r.URL.Path]
		}
		if !ok {
			t.Errorf("unexpected %s", r.URL)
			w.WriteHeader(404)
			return
		}
		_, _ = w.Write([]byte(strings.ReplaceAll(body, "BASE", srv.URL)))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func normalizes(t *testing.T, in *Inventory) {
	b, _ := json.Marshal(in)
	if _, err := idacquire.NormalizeCloud(b); err != nil {
		t.Fatal(err, string(b))
	}
}

func TestB44Entra(t *testing.T) {
	s := fake(t, map[string]string{
		"/v1.0/users":                     `{"value":[{"id":"u1","userPrincipalName":"alice@t"}],"@odata.nextLink":"BASE/v1.0/users?page=2"}`,
		"/v1.0/users?page=2":              `{"value":[{"id":"u2","userPrincipalName":"bob@t"}]}`,
		"/v1.0/groups":                    `{"value":[{"id":"g1","displayName":"IT"}]}`,
		"/v1.0/servicePrincipals":         `{"value":[{"id":"s1","displayName":"app"}]}`,
		"/v1.0/groups/g1/members":         `{"value":[{"id":"u2"}]}`,
		"/v1.0/directoryRoles":            `{"value":[{"id":"r1","displayName":"Global Administrator"}]}`,
		"/v1.0/directoryRoles/r1/members": `{"value":[{"id":"g1"},{"id":"s1"}]}`,
	})
	in, err := Entra(context.Background(), s.Client(), s.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if len(in.Principals) != 4 || len(in.Assignments) != 2 || len(in.RoleGrants) != 1 || len(in.Memberships) != 1 {
		t.Fatalf("%+v", in)
	}
	normalizes(t, in)
	if _, err := Entra(context.Background(), s.Client(), "http://graph.example", "tok"); err == nil {
		t.Fatal("plain http accepted")
	}
}

func TestB44RefusesForeignNextLink(t *testing.T) {
	s := fake(t, map[string]string{"/v1.0/users": `{"value":[],"@odata.nextLink":"https://evil.example/steal"}`})
	if _, err := Entra(context.Background(), s.Client(), s.URL, "tok"); err == nil || !strings.Contains(err.Error(), "outside") {
		t.Fatal("token would leave the configured host", err)
	}
}

func TestB44Azure(t *testing.T) {
	sub := "/subscriptions/sub1/providers/Microsoft.Authorization/"
	s := fake(t, map[string]string{
		sub + "roleDefinitions": `{"value":[{"id":"/x/owner","properties":{"roleName":"Owner"}},{"id":"/x/reader","properties":{"roleName":"Reader"}}]}`,
		sub + "roleAssignments": `{"value":[{"properties":{"roleDefinitionId":"/x/owner","principalId":"u1","principalType":"User"}},{"properties":{"roleDefinitionId":"/x/reader","principalId":"g1","principalType":"Group"}}]}`,
	})
	in, err := Azure(context.Background(), s.Client(), s.URL, "tok", "sub1")
	if err != nil {
		t.Fatal(err)
	}
	if len(in.Assignments) != 2 || len(in.RoleGrants) != 1 {
		t.Fatalf("%+v", in)
	}
	normalizes(t, in)
}

func TestB44AWS(t *testing.T) {
	export := `{
 "UserDetailList":[{"UserName":"alice","Arn":"arn:aws:iam::1:user/alice","GroupList":["admins"]}],
 "GroupDetailList":[{"GroupName":"admins","Arn":"arn:aws:iam::1:group/admins","AttachedManagedPolicies":[{"PolicyName":"AdministratorAccess","PolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}]}],
 "RoleDetailList":[
  {"RoleName":"deploy","Arn":"arn:aws:iam::1:role/deploy","AssumeRolePolicyDocument":{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::1:role/ci"}}]},
   "RolePolicyList":[{"PolicyDocument":"%7B%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22*%22%2C%22Resource%22%3A%22*%22%7D%5D%7D"}]},
  {"RoleName":"ci","Arn":"arn:aws:iam::1:role/ci","AssumeRolePolicyDocument":{"Statement":[]}}]}`
	in, err := AWS([]byte(export), "1")
	if err != nil {
		t.Fatal(err)
	}
	if len(in.RoleAssumptions) != 1 || len(in.RoleGrants) != 2 || len(in.Memberships) != 1 {
		t.Fatalf("%+v", in)
	}
	normalizes(t, in)
}
