// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// GHOST updates from the console (docs/ghost/VERSIONS.md). The console only
// looks for a newer published release and leaves a request in
// mise-a-jour/demande.json; ghost-mise-a-jour@INSTANCE.path, run as root,
// downloads the package, verifies its signature against the keys of the
// version already installed (never against anything the console or the
// download provides), installs it and runs the installer again with the
// settings recorded at installation. A console session alone can neither
// choose what is installed nor skip the signature.

var reRelease = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$`)

// versionFile is the version of the installed package (package/build.sh).
var versionFile = "/opt/ghost/VERSION"

// releasesURL lists the published releases (GitHub REST API).
var releasesURL = "https://api.github.com/repos/SamGhosted/SENTINEL/releases?per_page=30"

// Release is a published GHOST version.
type Release struct {
	Version   string    `json:"version"`
	Published time.Time `json:"published"`
	Notes     string    `json:"notes,omitempty"`
	URL       string    `json:"url,omitempty"`
	Signed    bool      `json:"signed"`  // SHA256SUMS and its signature are published
	Package   bool      `json:"package"` // the .deb this server installs is published
}

// UpgradeStatus is what the console shows on Administration › Mise à jour.
type UpgradeStatus struct {
	Installed string          `json:"installed"`
	Latest    *Release        `json:"latest,omitempty"`
	Newer     bool            `json:"newer"`
	Checked   bool            `json:"checked"`
	CheckErr  string          `json:"check_error,omitempty"`
	Pending   string          `json:"pending,omitempty"` // version requested, not yet picked up
	Last      json.RawMessage `json:"last,omitempty"`    // etat.json written by the server
}

func installedVersion() string {
	raw, err := os.ReadFile(versionFile) // #nosec G304 -- fixed path
	if v := strings.TrimSpace(string(raw)); err == nil && reRelease.MatchString(v) {
		return v
	}
	return ""
}

// newerVersion reports whether a is strictly greater than b (X.Y.Z).
func newerVersion(a, b string) bool {
	if b == "" {
		return reRelease.MatchString(a)
	}
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < 3 && i < len(pa) && i < len(pb); i++ {
		x, _ := strconv.Atoi(pa[i])
		y, _ := strconv.Atoi(pb[i])
		if x != y {
			return x > y
		}
	}
	return false
}

// latestRelease asks the release list for the newest published GHOST
// version (tags ghost-vX.Y.Z, drafts and pre-releases left out).
func latestRelease(ctx context.Context) (*Release, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, releasesURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "ghost-console")
	resp, err := http.DefaultClient.Do(req) // #nosec G107 -- fixed URL
	if err != nil {
		return nil, errUpgradeUnreachable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errUpgradeUnreachable
	}
	var list []struct {
		Tag        string    `json:"tag_name"`
		Draft      bool      `json:"draft"`
		Prerelease bool      `json:"prerelease"`
		Published  time.Time `json:"published_at"`
		Body       string    `json:"body"`
		HTML       string    `json:"html_url"`
		Assets     []struct {
			Name string `json:"name"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&list); err != nil {
		return nil, errUpgradeUnreadable
	}
	var best *Release
	for _, r := range list {
		v := strings.TrimPrefix(r.Tag, "ghost-v")
		if r.Draft || r.Prerelease || v == r.Tag || !reRelease.MatchString(v) {
			continue
		}
		if best != nil && !newerVersion(v, best.Version) {
			continue
		}
		rel := &Release{Version: v, Published: r.Published, URL: r.HTML}
		if len(r.Body) > 4000 {
			r.Body = r.Body[:4000] + "…"
		}
		rel.Notes = r.Body
		has := map[string]bool{}
		for _, a := range r.Assets {
			has[a.Name] = true
		}
		rel.Signed = has["SHA256SUMS"] && has["SHA256SUMS.sig"]
		rel.Package = has["ghost_"+v+"_amd64.deb"] || has["ghost_"+v+"_arm64.deb"]
		best = rel
	}
	return best, nil
}

var (
	errUpgradeUnreachable = upgradeError("liste des versions injoignable (accès à Internet ou à github.com refusé ?)")
	errUpgradeUnreadable  = upgradeError("liste des versions illisible")
)

type upgradeError string

func (e upgradeError) Error() string { return string(e) }

func (s *Server) upgradeStatus(w http.ResponseWriter, r *http.Request) {
	st := UpgradeStatus{Installed: installedVersion()}
	if raw, err := os.ReadFile(s.w.path("mise-a-jour", "etat.json")); err == nil && len(raw) < 64<<10 && json.Valid(raw) {
		st.Last = raw
	}
	if raw, err := os.ReadFile(s.w.path("mise-a-jour", "demande.json")); err == nil && len(raw) < 4<<10 {
		var d struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(raw, &d) == nil {
			st.Pending = d.Version
		}
	}
	if r.URL.Query().Get("check") == "1" {
		st.Checked = true
		rel, err := latestRelease(r.Context())
		switch {
		case err != nil:
			st.CheckErr = err.Error()
		case rel == nil:
			st.CheckErr = "aucune version de GHOST n'est encore publiée"
		default:
			st.Latest = rel
			st.Newer = newerVersion(rel.Version, st.Installed)
		}
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) upgradeRequest(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Version string `json:"version"`
	}
	if err := readJSON(r, 4<<10, &in); err != nil || !reRelease.MatchString(in.Version) {
		fail(w, http.StatusBadRequest, "version attendue (X.Y.Z)")
		return
	}
	cur := installedVersion()
	if cur == "" {
		fail(w, http.StatusConflict, "version installée inconnue : GHOST n'a pas été installé depuis un paquet, mettez-le à jour sur le serveur")
		return
	}
	if !newerVersion(in.Version, cur) {
		fail(w, http.StatusConflict, "cette version n'est pas plus récente que celle installée")
		return
	}
	s.act(w, r, "ghost.upgrade.requested", map[string]string{"from": cur, "to": in.Version}, func() (any, error) {
		dir := s.w.path("mise-a-jour")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		b, _ := json.Marshal(map[string]any{"version": in.Version, "from": cur, "by": sessionOf(r).User, "at": time.Now().UTC()})
		tmp := filepath.Join(dir, ".demande.part")
		if err := os.WriteFile(tmp, b, 0o600); err != nil {
			return nil, err
		}
		if err := os.Rename(tmp, filepath.Join(dir, "demande.json")); err != nil {
			_ = os.Remove(tmp)
			return nil, err
		}
		return map[string]string{"message": "Demande enregistrée : le serveur télécharge la version " + in.Version + ", vérifie sa signature puis l'installe. La console redémarre pendant l'installation (quelques minutes)."}, nil
	})
}
