// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"embed"
	"io/fs"
	"net/http"
	"sort"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
)

// helpFS holds the help topics shown in the console (Aide). 02-installer.md
// is a copy of docs/ghost/GUIDE-UTILISATEUR.md (help_test.go keeps them equal).
//
//go:embed help/*.md
var helpFS embed.FS

// HelpTopic is one page of the help, in Markdown.
type HelpTopic struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Text  string `json:"text"`
}

// HelpError is one refusal or error the console explains.
type HelpError struct {
	Cause   string `json:"cause"`
	Next    string `json:"next"`
	Contact string `json:"contact,omitempty"`
}

// Help is the whole help: topics, plus the explained errors. The actions
// come from /api/actions, the screens from the client.
type Help struct {
	Topics []HelpTopic `json:"topics"`
	Errors []HelpError `json:"errors"`
}

func loadHelp() (Help, error) {
	var h Help
	names, err := fs.Glob(helpFS, "help/*.md")
	if err != nil {
		return h, err
	}
	sort.Strings(names)
	for _, n := range names {
		b, err := helpFS.ReadFile(n)
		if err != nil {
			return h, err
		}
		text := string(b)
		title, _, _ := strings.Cut(text, "\n")
		id := strings.TrimSuffix(strings.TrimPrefix(n, "help/"), ".md")
		if i := strings.IndexByte(id, '-'); i > 0 {
			id = id[i+1:]
		}
		t := strings.TrimSpace(strings.TrimLeft(title, "#"))
		if id == "installer" {
			t = "Installer GHOST et premiers pas"
		}
		h.Topics = append(h.Topics, HelpTopic{ID: id, Title: t, Text: text})
	}
	for _, e := range errHelps {
		if e.fr != "" {
			h.Errors = append(h.Errors, HelpError{Cause: e.fr, Next: e.next, Contact: e.contact})
		}
	}
	return h, nil
}

func (s *Server) helpGet(w http.ResponseWriter, _ *http.Request) {
	h, err := loadHelp()
	if err != nil {
		fail(w, http.StatusInternalServerError, "aide illisible")
		return
	}
	writeJSON(w, http.StatusOK, h)
}

// mandateForm serves the blank mandate form the client fills in once for
// levels 3 to 5. The console only hands it out: the filled form is loaded on
// the server (sudo ghost-perimetre --depuis), never through a web session.
func (s *Server) mandateForm(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="mandat-ghost.txt"`)
	_, _ = w.Write([]byte(ctl.MandateFormTemplate))
}
