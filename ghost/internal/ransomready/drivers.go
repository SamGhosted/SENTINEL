// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ransomready

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

// Drivers read, never write: every API call is a GET (or the login the
// API requires). Credentials are secrets: from the environment (later the
// vault, E2), sent only in headers or the login body, never journaled nor
// copied into an error.

// ErrDriver wraps the failures of a driver.
var ErrDriver = errors.New("ransomready: backup solution")

func httpsURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("%w: invalid URL", ErrDriver)
	}
	if u.Scheme == "https" {
		return nil
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("%w: the URL must be https", ErrDriver)
}

func httpClient(c *http.Client) *http.Client {
	if c != nil {
		return c
	}
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func getJSON(ctx context.Context, c *http.Client, method, u string, h map[string]string, body io.Reader, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return fmt.Errorf("%w: request", ErrDriver)
	}
	for k, v := range h {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("%w: unreachable", ErrDriver)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: answered %d", ErrDriver, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(out); err != nil {
		return fmt.Errorf("%w: unreadable answer", ErrDriver)
	}
	return nil
}

// isolatedBy marks the sets the administrator declares isolated (a
// removable datastore, a copy job to tape, a hardened repository) when
// the API cannot tell.
func isolatedBy(names []string, name string, fallback Tri) Tri {
	for _, n := range names {
		if strings.EqualFold(n, name) {
			return Yes
		}
	}
	return fallback
}

// PBS reads Proxmox Backup Server (API token, read-only role DatastoreAudit).
type PBS struct {
	Base     string // https://pbs.example:8007
	Token    string // user@realm!tokenid:secret
	Isolated []string
	Client   *http.Client
}

func (p PBS) Name() string { return "pbs" }

func (p PBS) Jobs(ctx context.Context) ([]Job, error) {
	if err := httpsURL(p.Base); err != nil {
		return nil, err
	}
	c, h := httpClient(p.Client), map[string]string{"Authorization": "PBSAPIToken=" + p.Token}
	var stores struct {
		Data []struct {
			Store string `json:"store"`
		} `json:"data"`
	}
	base := strings.TrimRight(p.Base, "/") + "/api2/json/admin/datastore"
	if err := getJSON(ctx, c, http.MethodGet, base, h, nil, &stores); err != nil {
		return nil, err
	}
	var out []Job
	for _, s := range stores.Data {
		var snaps struct {
			Data []struct {
				Type  string `json:"backup-type"`
				ID    string `json:"backup-id"`
				Time  int64  `json:"backup-time"`
				Files []struct {
					Crypt string `json:"crypt-mode"`
				} `json:"files"`
				Verification *struct {
					State string `json:"state"`
				} `json:"verification"`
			} `json:"data"`
		}
		if err := getJSON(ctx, c, http.MethodGet, base+"/"+url.PathEscape(s.Store)+"/snapshots", h, nil, &snaps); err != nil {
			return nil, err
		}
		groups := map[string]*Job{}
		for _, sn := range snaps.Data {
			name := s.Store + "/" + sn.Type + "/" + sn.ID
			j := groups[name]
			if j == nil {
				j = &Job{Source: "pbs", Name: name, Encrypted: Unknown, Isolated: isolatedBy(p.Isolated, s.Store, Unknown)}
				groups[name] = j
			}
			t := time.Unix(sn.Time, 0).UTC()
			if sn.Verification != nil && sn.Verification.State == "failed" {
				continue // a snapshot that failed its verification is no backup
			}
			if t.After(j.LastOK) {
				j.LastOK = t
				enc := Yes
				for _, f := range sn.Files {
					if f.Crypt != "encrypt" {
						enc = No
					}
				}
				if len(sn.Files) == 0 {
					enc = Unknown
				}
				j.Encrypted = enc
			}
		}
		for _, j := range groups {
			out = append(out, *j)
		}
	}
	sort.Slice(out, func(i, k int) bool { return out[i].Name < out[k].Name })
	return out, nil
}

// Veeam reads Veeam Backup & Replication (REST API v1, a read-only
// "Backup Viewer" account). Encryption and immutability are not read from
// the job states: declare the isolated jobs (hardened repository, object
// lock) in Isolated.
type Veeam struct {
	Base, User, Password string
	Isolated             []string
	Client               *http.Client
}

func (v Veeam) Name() string { return "veeam" }

func (v Veeam) Jobs(ctx context.Context) ([]Job, error) {
	if err := httpsURL(v.Base); err != nil {
		return nil, err
	}
	c := httpClient(v.Client)
	base := strings.TrimRight(v.Base, "/")
	form := url.Values{"grant_type": {"password"}, "username": {v.User}, "password": {v.Password}}
	var tok struct {
		Access string `json:"access_token"`
	}
	h := map[string]string{"x-api-version": "1.1-rev0", "Content-Type": "application/x-www-form-urlencoded"}
	if err := getJSON(ctx, c, http.MethodPost, base+"/api/oauth2/token", h, strings.NewReader(form.Encode()), &tok); err != nil || tok.Access == "" {
		return nil, fmt.Errorf("%w: veeam: login refused", ErrDriver)
	}
	var states struct {
		Data []struct {
			Name       string    `json:"name"`
			LastRun    time.Time `json:"lastRun"`
			LastResult string    `json:"lastResult"`
		} `json:"data"`
	}
	if err := getJSON(ctx, c, http.MethodGet, base+"/api/v1/jobs/states", map[string]string{"x-api-version": "1.1-rev0", "Authorization": "Bearer " + tok.Access}, nil, &states); err != nil {
		return nil, err
	}
	var out []Job
	for _, s := range states.Data {
		j := Job{Source: "veeam", Name: s.Name, Encrypted: Unknown, Isolated: isolatedBy(v.Isolated, s.Name, Unknown), Detail: "dernier résultat : " + s.LastResult}
		if s.LastResult == "Success" || s.LastResult == "Warning" {
			j.LastOK = s.LastRun.UTC()
		}
		out = append(out, j)
	}
	return out, nil
}

// Synology reads Hyper Backup tasks through the DSM Web API (a read-only
// account).
type Synology struct {
	Base, User, Password string
	Isolated             []string
	Client               *http.Client
}

func (s Synology) Name() string { return "synology" }

func (s Synology) Jobs(ctx context.Context) ([]Job, error) {
	if err := httpsURL(s.Base); err != nil {
		return nil, err
	}
	c := httpClient(s.Client)
	base := strings.TrimRight(s.Base, "/") + "/webapi/entry.cgi"
	login := url.Values{"api": {"SYNO.API.Auth"}, "version": {"6"}, "method": {"login"}, "account": {s.User}, "passwd": {s.Password}, "format": {"sid"}}
	var auth struct {
		Success bool `json:"success"`
		Data    struct {
			SID string `json:"sid"`
		} `json:"data"`
	}
	// The DSM API takes the credentials as a form body (POST), never in the URL.
	if err := getJSON(ctx, c, http.MethodPost, base, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, strings.NewReader(login.Encode()), &auth); err != nil || !auth.Success {
		return nil, fmt.Errorf("%w: synology: login refused", ErrDriver)
	}
	q := url.Values{"api": {"SYNO.Backup.Task"}, "version": {"1"}, "method": {"list"}, "additional": {`["last_bkp_time","last_bkp_result","is_encrypted"]`}}
	var list struct {
		Success bool `json:"success"`
		Data    struct {
			Tasks []struct {
				Name      string `json:"name"`
				LastTime  string `json:"last_bkp_time"` // "2026/11/27 02:00"
				Result    string `json:"last_bkp_result"`
				Encrypted *bool  `json:"is_encrypted"`
			} `json:"task_list"`
		} `json:"data"`
	}
	if err := getJSON(ctx, c, http.MethodGet, base+"?"+q.Encode(), map[string]string{"Cookie": "id=" + auth.Data.SID}, nil, &list); err != nil || !list.Success {
		return nil, fmt.Errorf("%w: synology: task list refused", ErrDriver)
	}
	var out []Job
	for _, t := range list.Data.Tasks {
		j := Job{Source: "synology", Name: t.Name, Encrypted: Unknown, Isolated: isolatedBy(s.Isolated, t.Name, Unknown), Detail: "dernier résultat : " + t.Result}
		if t.Encrypted != nil {
			j.Encrypted = map[bool]Tri{true: Yes, false: No}[*t.Encrypted]
		}
		if tm, err := time.Parse("2006/01/02 15:04", t.LastTime); err == nil && (t.Result == "done" || t.Result == "success") {
			j.LastOK = tm.UTC()
		}
		out = append(out, j)
	}
	return out, nil
}

// readFile reads a bounded JSON output file.
func readFile(path string, out any) error {
	f, err := os.Open(path) // #nosec G304 -- chosen by the administrator
	if err != nil {
		return fmt.Errorf("%w: %s unreadable", ErrDriver, path)
	}
	defer func() { _ = f.Close() }()
	if err := json.NewDecoder(io.LimitReader(f, 64<<20)).Decode(out); err != nil {
		return fmt.Errorf("%w: %s is not the expected JSON output", ErrDriver, path)
	}
	return nil
}

// Restic reads the output of "restic snapshots --json" (restic always
// encrypts its repositories). The repository's isolation is declared
// (Isolated: an append-only rest-server, a removable disk).
type Restic struct {
	Path     string
	Repo     string
	Isolated bool
}

func (r Restic) Name() string { return "restic" }

func (r Restic) Jobs(context.Context) ([]Job, error) {
	var snaps []struct {
		Time     time.Time `json:"time"`
		Hostname string    `json:"hostname"`
		Paths    []string  `json:"paths"`
	}
	if err := readFile(r.Path, &snaps); err != nil {
		return nil, err
	}
	groups := map[string]*Job{}
	for _, s := range snaps {
		name := r.Repo + " : " + s.Hostname + " " + strings.Join(s.Paths, ",")
		j := groups[name]
		if j == nil {
			j = &Job{Source: "restic", Name: name, Encrypted: Yes, Isolated: map[bool]Tri{true: Yes, false: Unknown}[r.Isolated]}
			groups[name] = j
		}
		if s.Time.After(j.LastOK) {
			j.LastOK = s.Time.UTC()
		}
	}
	var out []Job
	for _, j := range groups {
		out = append(out, *j)
	}
	sort.Slice(out, func(i, k int) bool { return out[i].Name < out[k].Name })
	return out, nil
}

// Borg reads the output of "borg list --json" (with the repository's
// encryption mode).
type Borg struct {
	Path     string
	Repo     string
	Isolated bool
}

func (b Borg) Name() string { return "borg" }

func (b Borg) Jobs(context.Context) ([]Job, error) {
	var l struct {
		Archives []struct {
			Name string `json:"name"`
			Time string `json:"time"` // 2026-11-27T02:00:03.000000
		} `json:"archives"`
		Encryption struct {
			Mode string `json:"mode"`
		} `json:"encryption"`
	}
	if err := readFile(b.Path, &l); err != nil {
		return nil, err
	}
	j := Job{Source: "borg", Name: b.Repo, Encrypted: Yes, Isolated: map[bool]Tri{true: Yes, false: Unknown}[b.Isolated]}
	switch l.Encryption.Mode {
	case "none", "authenticated", "authenticated-blake2":
		j.Encrypted = No
	case "":
		j.Encrypted = Unknown
	}
	for _, a := range l.Archives {
		t, err := time.Parse("2006-01-02T15:04:05.999999", a.Time)
		if err == nil && t.After(j.LastOK) {
			j.LastOK = t.UTC()
		}
	}
	return []Job{j}, nil
}

// S3 reads a bucket's state from the AWS CLI outputs gathered in one file:
// {"bucket": …, "object_lock": <get-object-lock-configuration>,
// "encryption": <get-bucket-encryption>, "last_modified": RFC 3339}.
// Object lock in compliance (or governance) mode with a default retention
// is an immutable copy.
type S3 struct{ Path string }

func (s S3) Name() string { return "s3" }

func (s S3) Jobs(context.Context) ([]Job, error) {
	var f struct {
		Bucket     string `json:"bucket"`
		ObjectLock struct {
			Config struct {
				Enabled string `json:"ObjectLockEnabled"`
				Rule    *struct {
					Default struct {
						Mode  string `json:"Mode"`
						Days  int    `json:"Days"`
						Years int    `json:"Years"`
					} `json:"DefaultRetention"`
				} `json:"Rule"`
			} `json:"ObjectLockConfiguration"`
		} `json:"object_lock"`
		Encryption struct {
			Config struct {
				Rules []json.RawMessage `json:"Rules"`
			} `json:"ServerSideEncryptionConfiguration"`
		} `json:"encryption"`
		LastModified time.Time `json:"last_modified"`
	}
	if err := readFile(s.Path, &f); err != nil {
		return nil, err
	}
	j := Job{Source: "s3", Name: f.Bucket, LastOK: f.LastModified.UTC(), Encrypted: No, Isolated: No}
	if len(f.Encryption.Config.Rules) > 0 {
		j.Encrypted = Yes
	}
	lock := f.ObjectLock.Config
	if lock.Enabled == "Enabled" && lock.Rule != nil && (lock.Rule.Default.Days > 0 || lock.Rule.Default.Years > 0) {
		j.Isolated = Yes
		j.Detail = "verrouillage d'objet " + strings.ToLower(lock.Rule.Default.Mode)
	}
	return []Job{j}, nil
}
