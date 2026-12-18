// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package codeaudit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"
)

// Go rules work on the syntax tree (go/ast): the code is parsed, never
// type-checked, built or run.

var goSecretName = regexp.MustCompile(`(?i)(token|secret|password|passwd|nonce|salt|session|otp|apikey|key|iv)`)

// goSources are the calls whose result is user input (net/http and the
// usual routers).
var goSources = map[string]bool{"FormValue": true, "PostFormValue": true, "PathValue": true, "Query": true, "Param": true, "Params": true,
	"DefaultQuery": true, "PostForm": true, "GetHeader": true, "Cookie": true, "QueryParam": true, "FormFile": true}

type goFile struct {
	f       File
	fset    *token.FileSet
	imports map[string]string // local name -> import path
	out     []Issue
}

func scanGo(f File) []Issue {
	fset := token.NewFileSet()
	af, err := parser.ParseFile(fset, f.Path, f.Data, parser.SkipObjectResolution)
	if err != nil {
		return nil
	}
	g := &goFile{f: f, fset: fset, imports: map[string]string{}}
	classicalAt, hasPQ := 0, false
	for _, im := range af.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		name := p[strings.LastIndex(p, "/")+1:]
		if strings.HasPrefix(p, "math/rand") {
			name = "rand"
		}
		if im.Name != nil {
			name = im.Name.Name
		}
		g.imports[name] = p
		line := fset.Position(im.Pos()).Line
		switch p {
		case "crypto/md5", "crypto/sha1":
			g.add("GO-WEAK-HASH", CatCrypto, "CWE-328", "medium", "Algorithme d'empreinte faible ("+name+")", line, nil,
				"crypto/sha256 pour l'intégrité ; golang.org/x/crypto/argon2 ou bcrypt pour les mots de passe")
		case "crypto/des", "crypto/rc4":
			g.add("GO-WEAK-CIPHER", CatCrypto, "CWE-327", "high", "Chiffrement faible ("+name+")", line, nil, "crypto/aes en mode GCM (cipher.NewGCM)")
		case "crypto/rsa", "crypto/ecdh", "crypto/ecdsa", "crypto/elliptic":
			if classicalAt == 0 {
				classicalAt = line
			}
		case "crypto/mlkem", "crypto/mldsa", "crypto/hpke":
			hasPQ = true
		}
	}
	// Post-quantum agility (P9 B5): classical public-key code with no
	// post-quantum counterpart in the same file.
	if classicalAt > 0 && !hasPQ {
		g.add("GO-PQ-NOT-AGILE", CatCrypto, "CWE-327", "low", "Cryptographie à clé publique classique sans équivalent post-quantique", classicalAt, nil,
			"Prévoir l'hybride : crypto/mlkem (X25519MLKEM768) pour l'échange de clés, crypto/mldsa avec Ed25519 pour les signatures ; choisir l'algorithme d'après la clé (agilité)")
	}
	if pqCurvesFixed.Match(f.Data) && !pqCurvesHybrid.Match(f.Data) {
		g.add("GO-PQ-TLS-GROUPS", CatCrypto, "CWE-327", "medium", "Groupes TLS figés sans échange de clés hybride", 1, nil,
			"Ajouter tls.X25519MLKEM768 en tête de CurvePreferences, ou laisser la valeur par défaut de Go")
	}
	for _, d := range af.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
			g.function(fd)
		}
	}
	// Package-level rules (outside functions).
	ast.Inspect(af, func(n ast.Node) bool {
		if kv, ok := n.(*ast.KeyValueExpr); ok {
			if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "InsecureSkipVerify" {
				if v, ok := kv.Value.(*ast.Ident); ok && v.Name == "true" {
					g.add("GO-TLS-NOVERIFY", CatCrypto, "CWE-295", "high", "Vérification du certificat TLS désactivée", g.line(kv), nil,
						"Supprimer InsecureSkipVerify ; ajouter l'autorité interne à RootCAs si besoin")
				}
			}
		}
		return true
	})
	return g.out
}

func (g *goFile) line(n ast.Node) int { return g.fset.Position(n.Pos()).Line }

func (g *goFile) add(rule string, cat Category, cwe, sev, title string, line int, path []Step, fix string) {
	text := snippet(g.f.Data, line)
	g.out = append(g.out, Issue{ID: issueID(rule, g.f.Path, text), Rule: rule, Category: cat, CWE: cwe, Severity: sev, Title: title,
		File: g.f.Path, Line: line, Snippet: text, Path: path, Fix: fix, Source: "ghost"})
}

// callName returns "pkg.Func" or ".Method" for a call.
func callName(c *ast.CallExpr) (recv, name string) {
	switch fn := c.Fun.(type) {
	case *ast.SelectorExpr:
		if id, ok := fn.X.(*ast.Ident); ok {
			return id.Name, fn.Sel.Name
		}
		return "", fn.Sel.Name
	case *ast.Ident:
		return "", fn.Name
	}
	return "", ""
}

func isLiteral(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return true
	case *ast.ParenExpr:
		return isLiteral(x.X)
	case *ast.BinaryExpr:
		return isLiteral(x.X) && isLiteral(x.Y)
	case *ast.Ident:
		// Constants are conventionally named; an identifier may be a
		// constant, so it is not reported on its own.
		return true
	}
	return false
}

// dynamicString is a string built at run time: a concatenation with a
// non-literal part, or fmt.Sprintf.
func (g *goFile) dynamicString(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BinaryExpr:
		return x.Op == token.ADD && !(isBasicLit(x.X) && isBasicLit(x.Y))
	case *ast.CallExpr:
		r, n := callName(x)
		return g.imports[r] == "fmt" && strings.HasPrefix(n, "Sprint")
	case *ast.ParenExpr:
		return g.dynamicString(x.X)
	}
	return false
}

type taintState struct {
	vars map[string]int // variable -> line where it got user input
}

// tainted reports whether e carries user input, and from which line.
func (g *goFile) tainted(t *taintState, e ast.Expr) (int, bool) {
	from, found := 0, false
	ast.Inspect(e, func(n ast.Node) bool {
		if found {
			return false
		}
		switch x := n.(type) {
		case *ast.CallExpr:
			if _, name := callName(x); goSources[name] {
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sourceReceiver(name, sel.X) {
					from, found = g.line(x), true
				}
			}
		case *ast.SelectorExpr:
			// r.URL.Path, r.URL.RawQuery, r.Body, r.Header
			if s, ok := x.X.(*ast.SelectorExpr); ok && s.Sel.Name == "URL" && (x.Sel.Name == "Path" || x.Sel.Name == "RawQuery") {
				from, found = g.line(x), true
			}
		case *ast.Ident:
			if l, ok := t.vars[x.Name]; ok {
				from, found = l, true
			}
		}
		return true
	})
	return from, found
}

func (g *goFile) function(fd *ast.FuncDecl) {
	t := &taintState{vars: map[string]int{}}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for i, rhs := range x.Rhs {
				if from, ok := g.tainted(t, rhs); ok {
					var targets []ast.Expr
					if len(x.Lhs) != len(x.Rhs) {
						targets = x.Lhs[:1]
					} else {
						targets = x.Lhs[i : i+1]
					}
					for _, l := range targets {
						if id, ok := l.(*ast.Ident); ok && id.Name != "_" {
							t.vars[id.Name] = from
						}
					}
				}
				g.randFor(x.Lhs, rhs)
			}
		case *ast.CallExpr:
			g.sink(t, x)
		}
		return true
	})
}

// randFor reports math/rand used to make a secret value.
func (g *goFile) randFor(lhs []ast.Expr, rhs ast.Expr) {
	if p := g.imports["rand"]; !strings.HasPrefix(p, "math/rand") {
		return
	}
	name := ""
	for _, l := range lhs {
		if id, ok := l.(*ast.Ident); ok {
			name += id.Name
		}
	}
	if !goSecretName.MatchString(name) {
		return
	}
	uses := false
	ast.Inspect(rhs, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if r, _ := callName(c); r == "rand" {
				uses = true
			}
		}
		return !uses
	})
	if uses {
		g.add("GO-RAND", CatCrypto, "CWE-338", "medium", "Aléa non cryptographique pour une valeur de sécurité", g.line(rhs), nil,
			"crypto/rand (rand.Read, rand.Text) pour les jetons, clés et sels")
	}
}

func (g *goFile) path(from int, at ast.Node) []Step {
	if from == g.line(at) {
		return nil // source and use on the same line: the snippet shows both
	}
	return []Step{{File: g.f.Path, Line: from, What: "entrée utilisateur : " + snippet(g.f.Data, from)}, {File: g.f.Path, Line: g.line(at), What: "utilisation"}}
}

func (g *goFile) sink(t *taintState, c *ast.CallExpr) {
	recv, name := callName(c)
	pkg := g.imports[recv]
	arg := func(i int) ast.Expr {
		if i < len(c.Args) {
			return c.Args[i]
		}
		return nil
	}
	switch {
	case pkg == "" && (name == "Query" || name == "QueryRow" || name == "Exec" || name == "Prepare" || name == "Raw" ||
		name == "QueryContext" || name == "QueryRowContext" || name == "ExecContext" || name == "PrepareContext" || name == "Select" || name == "Get"):
		i := 0
		if strings.HasSuffix(name, "Context") || name == "Select" || name == "Get" {
			i = 1
		}
		if q := arg(i); q != nil && g.dynamicString(q) {
			var p []Step
			if from, ok := g.tainted(t, q); ok {
				p = g.path(from, c)
			}
			g.add("GO-SQLI", CatInjection, "CWE-89", "high", "Requête SQL construite dynamiquement", g.line(c), p,
				"Requête paramétrée : db.Query(\"... WHERE id = $1\", id)")
		}
	case pkg == "os/exec" && (name == "Command" || name == "CommandContext"):
		i := 0
		if name == "CommandContext" {
			i = 1
		}
		prog := arg(i)
		lit, _ := prog.(*ast.BasicLit)
		shell := lit != nil && regexp.MustCompile(`^"(/bin/|/usr/bin/)?(sh|bash|zsh|cmd(\.exe)?|powershell(\.exe)?|pwsh)"$`).MatchString(lit.Value)
		for _, a := range c.Args[i+1:] {
			if !isLiteral(a) || g.dynamicString(a) {
				from, ok := g.tainted(t, a)
				if shell || ok {
					var p []Step
					sev := "high"
					if ok {
						p, sev = g.path(from, c), "critical"
					}
					g.add("GO-CMDI", CatInjection, "CWE-78", sev, "Commande système construite dynamiquement", g.line(c), p,
						"exec.Command(\"prog\", arg) sans interpréteur de commandes, avec des arguments validés")
					return
				}
			}
		}
		if prog != nil && !isLiteral(prog) {
			if from, ok := g.tainted(t, prog); ok {
				g.add("GO-CMDI", CatInjection, "CWE-78", "critical", "Programme exécuté choisi par l'utilisateur", g.line(c), g.path(from, c), "Liste blanche des programmes")
			}
		}
	case pkg == "net/http" && name == "Redirect":
		if u := arg(2); u != nil {
			if from, ok := g.tainted(t, u); ok {
				g.add("GO-REDIRECT", CatRedirect, "CWE-601", "medium", "Redirection vers une adresse choisie par l'utilisateur", g.line(c), g.path(from, c),
					"N'accepter que des chemins relatifs connus (commençant par « / » et pas par « // »)")
			}
		}
	case (pkg == "os" && (name == "Open" || name == "ReadFile" || name == "OpenFile" || name == "Create" || name == "Remove" || name == "WriteFile")) ||
		(pkg == "net/http" && name == "ServeFile") || (pkg == "path/filepath" && name == "Join"):
		for _, a := range c.Args {
			if from, ok := g.tainted(t, a); ok {
				g.add("GO-PATH", CatPath, "CWE-22", "high", "Chemin de fichier choisi par l'utilisateur", g.line(c), g.path(from, c),
					"os.OpenRoot (Go 1.24) ou filepath.Clean puis vérifier que le chemin reste sous le répertoire prévu")
				return
			}
		}
	case pkg == "net/http" && (name == "Get" || name == "Post" || name == "Head" || name == "NewRequest" || name == "NewRequestWithContext"):
		for _, a := range c.Args {
			if from, ok := g.tainted(t, a); ok {
				g.add("GO-SSRF", CatSSRF, "CWE-918", "high", "Requête serveur vers une adresse choisie par l'utilisateur", g.line(c), g.path(from, c),
					"Liste blanche des hôtes ; refuser les adresses internes après résolution (Dialer.Control)")
				return
			}
		}
	case (pkg == "html/template" && (name == "HTML" || name == "JS" || name == "URL" || name == "HTMLAttr")):
		if a := arg(0); a != nil && !isBasicLit(a) {
			var p []Step
			if from, ok := g.tainted(t, a); ok {
				p = g.path(from, c)
			}
			g.add("GO-XSS", CatXSS, "CWE-79", "high", "Échappement HTML contourné (template."+name+")", g.line(c), p,
				"Passer la valeur brute au gabarit et laisser html/template l'échapper")
		}
	case pkg == "fmt" && (name == "Fprintf" || name == "Fprint" || name == "Fprintln"):
		if w, ok := arg(0).(*ast.Ident); ok && w.Name == "w" {
			for _, a := range c.Args[1:] {
				if from, ok := g.tainted(t, a); ok {
					g.add("GO-XSS", CatXSS, "CWE-79", "high", "Entrée utilisateur écrite dans la réponse sans échappement", g.line(c), g.path(from, c),
						"html/template, ou html.EscapeString sur la valeur")
					return
				}
			}
		}
	case pkg == "encoding/gob" && name == "NewDecoder":
		if a := arg(0); a != nil {
			if from, ok := g.tainted(t, a); ok {
				g.add("GO-DESER", CatDeserialize, "CWE-502", "medium", "Désérialisation gob de données reçues", g.line(c), g.path(from, c), "encoding/json avec une structure fixe")
			}
		}
	}
}

// sourceReceiver keeps "Query" for r.URL.Query() and the router contexts
// (c, ctx, e): db.Query is a sink, not a source.
func sourceReceiver(name string, x ast.Expr) bool {
	if name != "Query" {
		return true
	}
	switch r := x.(type) {
	case *ast.SelectorExpr:
		return r.Sel.Name == "URL"
	case *ast.Ident:
		return r.Name == "c" || r.Name == "ctx" || r.Name == "e"
	}
	return false
}

// isBasicLit is a string literal or a concatenation of literals only.
func isBasicLit(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return true
	case *ast.ParenExpr:
		return isBasicLit(x.X)
	case *ast.BinaryExpr:
		return isBasicLit(x.X) && isBasicLit(x.Y)
	}
	return false
}

var (
	pqCurvesFixed  = regexp.MustCompile(`CurvePreferences\s*:`)
	pqCurvesHybrid = regexp.MustCompile(`MLKEM`)
)
