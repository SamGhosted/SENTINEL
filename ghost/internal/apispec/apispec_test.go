// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apispec

import (
	"testing"
)

const openapiYAML = `
openapi: 3.0.1
info:
  title: Boutique API
security:
  - bearerAuth: []
paths:
  /products:
    get:
      parameters:
        - name: q
          in: query
        - name: sort
          in: query
  /products/{id}:
    get:
      parameters:
        - name: id
          in: path
  /public/health:
    get:
      security: []
`

func TestOpenAPIInventoryAndPlan(t *testing.T) {
	inv, err := Parse([]byte(openapiYAML))
	if err != nil {
		t.Fatal(err)
	}
	if inv.Format != "openapi3" || inv.Title != "Boutique API" || len(inv.Endpoints) != 3 {
		t.Fatalf("%+v", inv)
	}
	by := map[string]Endpoint{}
	for _, e := range inv.Endpoints {
		by[e.Path] = e
	}
	if !by["/products"].Secured || len(by["/products"].QueryParams) != 2 {
		t.Fatalf("/products: %+v", by["/products"])
	}
	if len(by["/products/{id}"].IDParams) != 1 || by["/products/{id}"].IDParams[0] != "id" {
		t.Fatalf("/products/{id}: %+v", by["/products/{id}"])
	}
	if by["/public/health"].Secured { // security: [] overrides the global requirement
		t.Fatal("/public/health should be unsecured")
	}
	p := inv.Plan()
	// Only templated-free paths are requestable; SQL-time targets come from them.
	if !has(p.Paths, "/products") || !has(p.Paths, "/public/health") || has(p.Paths, "/products/{id}") {
		t.Fatalf("paths: %v", p.Paths)
	}
	if !has(p.SQLTime, "/products:q") || !has(p.SQLTime, "/products:sort") {
		t.Fatalf("sqltime: %v", p.SQLTime)
	}
	if !has(p.BOLAReview, "GET /products/{id}") {
		t.Fatalf("bola: %v", p.BOLAReview)
	}
	if !has(p.NoAuth, "GET /public/health") {
		t.Fatalf("no_auth: %v", p.NoAuth)
	}
}

const swaggerJSON = `{"swagger":"2.0","info":{"title":"Legacy"},"basePath":"/v1",
"paths":{"/users/{userId}":{"get":{"parameters":[{"name":"userId","in":"path"}]}}}}`

func TestSwagger2BasePath(t *testing.T) {
	inv, err := Parse([]byte(swaggerJSON))
	if err != nil || inv.Format != "swagger2" || inv.BasePath != "/v1" {
		t.Fatalf("%+v %v", inv, err)
	}
	p := inv.Plan()
	if !has(p.BOLAReview, "GET /v1/users/{userId}") {
		t.Fatalf("bola with basePath: %v", p.BOLAReview)
	}
	if !has(p.NoAuth, "GET /v1/users/{userId}") {
		t.Fatalf("no_auth: %v", p.NoAuth)
	}
}

const postmanJSON = `{"info":{"name":"Coll","schema":"v2.1.0"},"item":[
  {"name":"folder","item":[
    {"name":"get user","request":{"method":"GET","url":{"raw":"https://api.x/users/:id?x=1","path":["users",":id"],"query":[{"key":"x"}]}}}
  ]},
  {"name":"list","request":{"method":"GET","url":{"raw":"https://api.x/items"},"auth":{"type":"bearer"}}}
]}`

func TestPostman(t *testing.T) {
	inv, err := Parse([]byte(postmanJSON))
	if err != nil || inv.Format != "postman" || len(inv.Endpoints) != 2 {
		t.Fatalf("%+v %v", inv, err)
	}
	p := inv.Plan()
	if !has(p.BOLAReview, "GET /users/:id") {
		t.Fatalf("bola: %v", p.BOLAReview)
	}
	// /items is secured (auth present), /users/:id is not.
	if has(p.NoAuth, "GET /items") || !has(p.NoAuth, "GET /users/:id") {
		t.Fatalf("no_auth: %v", p.NoAuth)
	}
}

func TestRejectsGarbage(t *testing.T) {
	if _, err := Parse([]byte("not a spec at all")); err == nil {
		t.Fatal("garbage accepted")
	}
	if _, err := Parse(nil); err == nil {
		t.Fatal("empty accepted")
	}
}

func has(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
