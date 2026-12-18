// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
)

// The console's mandate drop box. An administrator loads a form signed with
// an instance administrator's personal key (ghost-cle signer-formulaire);
// the console only checks it is readable and signed, then leaves it in
// mandats/depot. ghost-perimetre@INSTANCE.path applies it on the server
// after ghostd has verified the signature against the keys registered there
// (sudo ghost-perimetre --cle-admin): holding a console session is never
// enough to extend a scope.

var reBoxName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

// toolsDir holds ghost-cle for the approvers' computers (install.sh).
var toolsDir = "/usr/local/share/ghost/outils"

var tools = map[string]string{
	"windows":     "ghost-cle-windows.exe",
	"macos-arm64": "ghost-cle-macos-arm64",
	"macos-intel": "ghost-cle-macos-intel",
	"linux":       "ghost-cle-linux",
}

// BoxEntry is a form waiting or its outcome.
type BoxEntry struct {
	Name   string    `json:"name"`
	State  string    `json:"state"` // en attente, appliqué, refusé
	Output string    `json:"output,omitempty"`
	At     time.Time `json:"at"`
}

func (s *Server) mandateBoxPut(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Form string `json:"form"`
	}
	if err := readJSON(r, 96<<10, &in); err != nil || len(in.Form) == 0 || len(in.Form) > 64<<10 {
		fail(w, http.StatusBadRequest, "formulaire attendu (64 Kio au plus)")
		return
	}
	f, err := ctl.ParseMandateForm([]byte(in.Form))
	if err != nil {
		fail(w, http.StatusBadRequest, "formulaire refusé : "+err.Error())
		return
	}
	if !strings.Contains(in.Form, ctl.FormSignatureField+":") {
		fail(w, http.StatusBadRequest, "formulaire non signé : un administrateur d'instance le signe sur son poste (ghost-cle signer-formulaire)")
		return
	}
	if !reBoxName.MatchString(f.Mandate) {
		fail(w, http.StatusBadRequest, "nom de mandat invalide")
		return
	}
	name := f.Mandate + "-" + time.Now().UTC().Format("20060102T150405")
	s.act(w, r, "mandate.form.deposited", map[string]string{"mandate": f.Mandate, "level": fmt.Sprint(int(f.Level)), "box": name}, func() (any, error) {
		dir := s.w.path("mandats", "depot")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		// Written then renamed: the server never sees half a form.
		tmp := filepath.Join(dir, "."+name+".part")
		if err := os.WriteFile(tmp, []byte(in.Form), 0o600); err != nil {
			return nil, err
		}
		if err := os.Rename(tmp, filepath.Join(dir, name+".txt")); err != nil {
			_ = os.Remove(tmp)
			return nil, err
		}
		return map[string]string{"name": name, "message": "Formulaire déposé : le serveur vérifie la signature puis applique le mandat (environ une minute)."}, nil
	})
}

func (s *Server) mandateBoxList(w http.ResponseWriter, _ *http.Request) {
	var out []BoxEntry
	read := func(sub, state string) {
		ents, _ := os.ReadDir(s.w.path("mandats", sub))
		for _, e := range ents {
			n := strings.TrimSuffix(e.Name(), ".txt")
			if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".txt") || !reBoxName.MatchString(n) {
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			b := BoxEntry{Name: n, State: state, At: info.ModTime().UTC()}
			if sub == "resultats" {
				raw, err := os.ReadFile(filepath.Join(s.w.path("mandats", sub), e.Name())) // #nosec G304 -- checked name in our workspace
				if err != nil || len(raw) > 256<<10 {
					continue
				}
				st, rest, _ := strings.Cut(string(raw), "\n")
				b.State, b.Output = st, strings.TrimSpace(rest)
			}
			out = append(out, b)
		}
	}
	read("depot", "en attente")
	read("resultats", "")
	sort.Slice(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) toolGet(w http.ResponseWriter, r *http.Request) {
	name, ok := tools[r.PathValue("os")]
	if !ok {
		fail(w, http.StatusNotFound, "système inconnu")
		return
	}
	f, err := os.Open(filepath.Join(toolsDir, name)) // #nosec G304 -- fixed names
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fail(w, http.StatusNotFound, "ghost-cle n'est pas installé sur ce serveur (installez GHOST depuis un paquet publié)")
			return
		}
		fail(w, http.StatusInternalServerError, "ghost-cle illisible")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	http.ServeContent(w, r, name, time.Time{}, f)
}
