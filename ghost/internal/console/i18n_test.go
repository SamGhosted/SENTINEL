// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/i18n"
)

// E19: every text the console sends to a person (the literal messages of
// fail and of the errors it returns) has its translation in every
// catalog: nothing displayed stays hard-coded in one language.
func TestNoUntranslatedText(t *testing.T) {
	if err := i18n.LoadError(); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob("*.go")
	fset := gotoken.NewFileSet()
	var missing []string
	seen := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			var lit *ast.BasicLit
			switch fn := call.Fun.(type) {
			case *ast.Ident:
				if (fn.Name == "fail" && len(call.Args) == 3) || (fn.Name == "tr" && len(call.Args) == 2) {
					lit, _ = call.Args[len(call.Args)-1].(*ast.BasicLit)
				}
			case *ast.SelectorExpr:
				if x, ok := fn.X.(*ast.Ident); ok && x.Name == "errors" && fn.Sel.Name == "New" && len(call.Args) == 1 {
					lit, _ = call.Args[0].(*ast.BasicLit)
				}
			}
			if lit == nil || lit.Kind != gotoken.STRING {
				return true
			}
			s, _ := strconv.Unquote(lit.Value)
			if seen[s] {
				return true
			}
			seen[s] = true
			for _, l := range i18n.Languages[1:] {
				if _, ok := i18n.Catalog(l)[s]; !ok {
					missing = append(missing, l+": "+s)
				}
			}
			return true
		})
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("untranslated texts:\n%s", strings.Join(missing, "\n"))
	}
	if len(seen) < 20 {
		t.Fatalf("only %d texts found: the checker misses them", len(seen))
	}
}

// The user's language follows the session; the browser's before.
func TestLanguageChoice(t *testing.T) {
	_, h, users := setup(t)
	c := login(t, h, "sam", users["sam"])
	if w := c.do("POST", "/api/upload?kind=nope", []byte("{}")); !strings.Contains(w.Body.String(), "type : export") {
		t.Fatalf("%s", w.Body)
	}
	if w := c.do("POST", "/api/me/lang", map[string]string{"Lang": "de"}); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w := c.do("POST", "/api/upload?kind=nope", []byte("{}")); !strings.Contains(w.Body.String(), "Typ: export, answers, set oder netmap") {
		t.Fatalf("%s", w.Body)
	}
	if w := c.do("POST", "/api/me/lang", map[string]string{"Lang": "klingon"}); w.Code == 200 {
		t.Fatal("unknown language accepted")
	}
	if w := c.do("GET", "/api/me", nil); !strings.Contains(w.Body.String(), `"lang":"de"`) || !strings.Contains(w.Body.String(), "ANSSI") {
		t.Fatalf("%s", w.Body)
	}
	_ = url.Values{}
}

func TestAuthoritiesByCountry(t *testing.T) {
	ws, _, _ := setup(t)
	ws.Country = "DE"
	reg, err := ws.Register()
	if err != nil || !strings.Contains(reg.Authority, "BSI") || !strings.Contains(strings.ToLower(reg.DPA), "datenschutz") {
		t.Fatalf("%+v %v", reg, err)
	}
	if a, ok := i18n.AuthoritiesOf("zz"); ok || a.Country != "FR" {
		t.Fatal("unknown country")
	}
	if i18n.FromAcceptLanguage("it-IT,it;q=0.9,en;q=0.5") != "it" || i18n.FromAcceptLanguage("ja") != "fr" || i18n.FromAcceptLanguage("en;q=0.2,es;q=0.8") != "es" {
		t.Fatal("Accept-Language")
	}
}
