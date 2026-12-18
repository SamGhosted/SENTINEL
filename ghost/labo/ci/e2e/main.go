// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command e2e is the user audit of an installed GHOST (labo/ci/e2e/run.sh):
// it signs in to the console like a person (password + TOTP), then uses the
// console's buttons through its API, exactly as the web page does, and
// reports each step as OK or FAIL with the console's own message. It never
// runs a GHOST program itself: what fails here fails for a user.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

type client struct {
	base string
	h    *http.Client
	csrf string
}

func (c *client) call(method, path string, in any, out any) (int, string, error) {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.csrf != "" {
		req.Header.Set("X-Ghost-CSRF", c.csrf)
	}
	resp, err := c.h.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if out != nil && resp.StatusCode < 300 {
		_ = json.Unmarshal(raw, out)
	}
	return resp.StatusCode, string(raw), nil
}

type job struct {
	ID, Action, State, Output, Errors, Imported string
	Code                                        int
}

var failures int

// upload sends a file as the drop zones of the page do.
func (c *client) upload(path, name string, data []byte) (int, string) {
	req, _ := http.NewRequest("POST", c.base+path, bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Ghost-Filename", name)
	req.Header.Set("X-Ghost-CSRF", c.csrf)
	resp, err := c.h.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, string(raw)
}

// signIn logs a person in with a password and a TOTP key.
func signIn(base string, tr http.RoundTripper, user, password, secret string) (*client, error) {
	jar, _ := cookiejar.New(nil)
	c := &client{base: base, h: &http.Client{Jar: jar, Timeout: 120 * time.Second, Transport: tr}}
	code, _ := totp.GenerateCode(secret, time.Now())
	var who struct{ User, Role, CSRF string }
	st, body, err := c.call("POST", "/api/login", map[string]string{"User": user, "Password": password, "Code": code}, &who)
	if err != nil || st != 200 {
		return nil, fmt.Errorf("%d %s %v", st, body, err)
	}
	c.csrf = who.CSRF
	return c, nil
}

func ok(cond bool, step, detail string) {
	if cond {
		detail = ""
	}
	report(cond, step, detail)
}

func report(ok bool, step, detail string) {
	tag := "OK  "
	if !ok {
		tag = "FAIL"
		failures++
	}
	fmt.Printf("[%s] %s", tag, step)
	if detail != "" {
		fmt.Printf("\n       %s", strings.ReplaceAll(strings.TrimSpace(detail), "\n", "\n       "))
	}
	fmt.Println()
}

// action presses one console button and waits for its run to end.
func (c *client) action(id string, params map[string]string, want string) job {
	var started job
	code, body, err := c.call("POST", "/api/actions/"+id, params, &started)
	if msg, ok := strings.CutPrefix(want, "blocked:"); ok {
		// Known to wait for a human decision: the console must say so clearly.
		if code >= 300 && strings.Contains(body, msg) {
			fmt.Printf("[WAIT] action %s (waits for a decision, the console says so)\n       %s\n", id, body)
			return job{}
		}
		report(false, "action "+id, fmt.Sprintf("expected a clear refusal mentioning %q, got %d %s", msg, code, body))
		return job{}
	}
	if err != nil || code >= 300 {
		report(false, "action "+id, fmt.Sprintf("refused by the console: %d %s %v", code, body, err))
		return job{}
	}
	if started.ID == "" { // internal action: result returned at once
		report(true, "action "+id, clip(body))
		return job{State: "réussi", Output: body}
	}
	deadline := time.Now().Add(15 * time.Minute)
	for time.Now().Before(deadline) {
		var jobs []job
		_, _, _ = c.call("GET", "/api/jobs", nil, &jobs)
		for _, j := range jobs {
			if j.ID == started.ID && j.State != "en cours" {
				ok := j.State == "réussi" && (want == "" || strings.Contains(j.Output+j.Imported, want))
				report(ok, "action "+id, fmt.Sprintf("state=%s code=%d imported=%q\n%s%s", j.State, j.Code, j.Imported, clip(j.Output), clip(j.Errors)))
				return j
			}
		}
		time.Sleep(2 * time.Second)
	}
	report(false, "action "+id, "still running after 15 minutes")
	return job{}
}

func clip(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 1500 {
		s = s[:1500] + " …"
	}
	if s != "" {
		s += "\n"
	}
	return s
}

func main() {
	url := flag.String("url", "https://localhost:8770", "console URL")
	ca := flag.String("ca", "/etc/ghost/main/tls/ca.crt", "console CA")
	log := flag.String("install-log", "", "output of install.sh (password and TOTP link)")
	user := flag.String("user", "", "administrator")
	target := flag.String("target", "", "private address of the machine with the test applications")
	sshUser := flag.String("ssh-user", "", "read-only SSH account on the target (collect)")
	sshKey := flag.String("ssh-key", "", "its private key file")
	iface := flag.String("iface", "", "interface for the passive listening")
	firewalled := flag.String("firewalled", "", "address of a machine whose firewall drops every port but 3000")
	flag.Parse()

	raw, err := os.ReadFile(*log)
	must(err)
	tok := regexp.MustCompile(`https://\S+/#premier-acces/([A-Za-z0-9_-]+)`).FindSubmatch(raw)
	if tok == nil {
		fmt.Println("[FAIL] the installer did not show the first-access link")
		os.Exit(1)
	}
	pool := x509.NewCertPool()
	pem, err := os.ReadFile(*ca)
	must(err)
	pool.AppendCertsFromPEM(pem)
	jar, _ := cookiejar.New(nil)
	c := &client{base: *url, h: &http.Client{Jar: jar, Timeout: 60 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}}

	// 1. First access by the link the installer showed, as in a browser:
	// the account cannot sign in before; the QR code's key is read from
	// the page; the password is chosen here.
	var info struct {
		User   string `json:"user"`
		OTPURI string `json:"otp_uri"`
		OTPQR  string `json:"otp_qr"`
	}
	pw := "phrase de passe du labo " + strconv.FormatInt(time.Now().UnixNano(), 36)
	if st, body, _ := c.call("POST", "/api/login", map[string]string{"User": *user, "Password": pw, "Code": "000000"}, nil); st == 200 {
		report(false, "no sign-in before the first access", body)
	}
	st, body, err := c.call("POST", "/api/enrol/info", map[string]string{"Token": string(tok[1])}, &info)
	report(err == nil && st == 200 && info.User == *user && strings.HasPrefix(info.OTPQR, "data:image/png;base64,"), "first-access page (QR code shown)", fmt.Sprintf("%d %s", st, clip(body)))
	key, err := otp.NewKeyFromURL(info.OTPURI)
	must(err)
	code0, _ := totp.GenerateCode(key.Secret(), time.Now())
	st, body, _ = c.call("POST", "/api/enrol/accept", map[string]string{"Token": string(tok[1]), "Password": pw, "Code": code0}, nil)
	report(st == 200, "first access: password chosen, QR scanned, code confirmed", fmt.Sprintf("%d %s", st, clip(body)))
	if st, _, _ := c.call("POST", "/api/enrol/info", map[string]string{"Token": string(tok[1])}, nil); st == 200 {
		report(false, "the first-access link works only once", "")
	}

	// Sign in.
	codeNow, _ := totp.GenerateCode(key.Secret(), time.Now())
	var who struct{ User, Role, CSRF string }
	st, body, err = c.call("POST", "/api/login", map[string]string{"User": *user, "Password": pw, "Code": codeNow}, &who)
	if err != nil || st != 200 {
		report(false, "sign in", fmt.Sprintf("%d %s %v", st, body, err))
		os.Exit(1)
	}
	c.csrf = who.CSRF
	report(true, "sign in as "+who.User+" ("+who.Role+")", "")

	// 2. Every page the console shows reads its API without error.
	for _, p := range []string{"/api/me", "/api/assistant", "/api/actions", "/api/jobs", "/api/findings", "/api/inventory", "/api/coverage"} {
		st, body, _ := c.call("GET", p, nil, nil)
		report(st == 200, "page "+p, map[bool]string{true: "", false: fmt.Sprintf("%d %s", st, clip(body))}[st == 200])
	}

	// 3. First-run assistant: authorized networks.
	net := *target + "/32"
	ranges := []string{net}
	if *firewalled != "" {
		ranges = append(ranges, *firewalled+"/32")
	}
	st, body, _ = c.call("POST", "/api/assistant/networks", map[string]any{"Ranges": ranges, "Confirm": true}, nil)
	report(st == 200, "assistant: authorized networks "+net, map[bool]string{true: "", false: body}[st == 200])

	// 4. Network assessment, with each kind of port value the form offers.
	yes := "oui"
	for _, ports := range []string{"", "infra", "web", "22,3000,8080", "3000-3002"} {
		j := c.action("assess", map[string]string{"range": *target, "ports": ports, "confirm": yes}, "")
		if j.State == "réussi" && !strings.Contains(j.Imported, "") {
			report(false, "assess import", j.Imported)
		}
	}
	if *firewalled != "" {
		j := c.action("assess", map[string]string{"range": *firewalled, "ports": "infra", "confirm": yes}, "")
		ok := strings.Contains(j.Output, "3000")
		report(ok, "machine behind a firewall: port 3000 found on "+*firewalled, map[bool]string{true: "", false: clip(j.Output)}[ok])
	}
	var inv any
	st, body, _ = c.call("GET", "/api/inventory", nil, &inv)
	report(st == 200 && strings.Contains(body, *target), "Parc shows "+*target, map[bool]string{true: "", false: clip(body)}[st == 200 && strings.Contains(body, *target)])
	st, body, _ = c.call("GET", "/api/findings", nil, nil)
	report(st == 200 && len(body) > 20, "Constats not empty", map[bool]string{true: "", false: clip(body)}[st == 200 && len(body) > 20])

	// 5. Internal authority and console certificate.
	c.action("trust.ca.init", map[string]string{"org": "Audit", "domains": "ghost.audit", "ranges": net}, "")
	c.action("trust.ca.issue", map[string]string{"names": "ghost.audit," + *target}, "")

	// 6. Vulnerability data (Internet).
	c.action("bases.cve", map[string]string{"packages": "Debian:openssl"}, "")
	// Without a publisher, the bases come from the official sources.
	c.action("bases.update", map[string]string{}, "")

	// 7. Vault and collection.
	if *sshKey != "" {
		k, err := os.ReadFile(*sshKey)
		must(err)
		c.action("vault.add", map[string]string{"id": "ssh-audit", "kind": "ssh", "scope": net, "user": *sshUser, "secret": string(k)}, "")
		c.action("vault.list", map[string]string{}, "ssh-audit")
		j := c.action("collect.run", map[string]string{}, "relevé réussi")
		ok(strings.Contains(j.Imported, "configuration"), "collection versée dans la console (configuration, Parc)", j.Imported)
		// The distribution's base, named by the collection itself.
		eco := regexp.MustCompile(`« ([A-Za-z]+:[0-9.]+(:LTS)?) »`).FindStringSubmatch(j.Imported)
		if eco == nil {
			ok(strings.Contains(j.Imported, "vulnérabilité"), "relevé : vulnérabilités ou base à télécharger nommée", j.Imported)
		} else {
			d := c.action("bases.distro", map[string]string{"ecosystem": eco[1]}, "")
			ok(strings.Contains(d.Imported, "vulnérabilité"), "base "+eco[1]+" puis réévaluation des machines relevées", d.Imported)
		}
		var vr []any
		st, body, _ := c.call("GET", "/api/vulns", nil, &vr)
		ok(st == 200 && len(vr) > 0, "page Vulnérabilités remplie par le relevé", clip(body))
	}

	// 8. Passive listening.
	if *iface != "" {
		c.action("listen.run", map[string]string{"iface": *iface, "duration": "1m"}, "blocked:CAP_NET_RAW")
	}

	// 9. Apicu agent, installed with the command the console shows, on the
	// machine it protects (here the same machine).
	var ag map[string]string
	st, body, _ = c.call("POST", "/api/actions/agent.install", map[string]string{"id": "audit-web", "upstream": "http://127.0.0.1:3000", "hub": strings.TrimRight(*url, "/")}, &ag)
	ok(st == 200 && strings.Contains(ag["install"], "/download/ghost-apicu"), "agent Apicu : commande d'installation", body)
	if ag["install"] != "" {
		out, err := exec.Command("sudo", "bash", "-c", ag["install"]).CombinedOutput() // #nosec G204 -- the command the console shows the user
		ok(err == nil, "agent Apicu : la commande copiée s'exécute sur la machine protégée", string(out))
		seen := false
		for i := 0; i < 30 && !seen; i++ {
			time.Sleep(2 * time.Second)
			_, b, _ := c.call("GET", "/api/apicu", nil, nil)
			seen = strings.Contains(b, `"online":true`)
		}
		ok(seen, "agent Apicu vu en ligne dans la console", "")
		r, err := http.Get("http://127.0.0.1/") // #nosec G107 -- the protected test site
		ok(err == nil && r.StatusCode < 500, "site servi au travers de l'agent", fmt.Sprint(err))
	}

	// 10. Users, from the console only.
	var en struct{ User, Password, Otp_key string }
	st, body, _ = c.call("POST", "/api/users", map[string]string{"Name": "ana", "Role": "analyste"}, &en)
	ok(st == 200 && en.Password != "", "Administration › Utilisateurs : création d'un compte", body)
	var ana *client
	if en.Password != "" {
		var err error
		ana, err = signIn(*url, c.h.Transport, "ana", en.Password, en.Otp_key)
		ok(err == nil, "le nouveau compte se connecte (mot de passe + TOTP)", fmt.Sprint(err))
	}

	// 11. Code source: an archive dropped on the page.
	var arc bytes.Buffer
	gz := gzip.NewWriter(&arc)
	tw := tar.NewWriter(gz)
	src := []byte("package main\n\nconst awsKey = \"AKIAIOSFODNN7EXAMPLE\"\nconst awsSecret = \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"\n")
	_ = tw.WriteHeader(&tar.Header{Name: "app/main.go", Mode: 0o644, Size: int64(len(src))})
	_, _ = tw.Write(src)
	_ = tw.Close()
	_ = gz.Close()
	st, body = c.upload("/api/code", "boutique.tar.gz", arc.Bytes())
	ok(st == 200, "Résultats › Code source : archive analysée", body)

	// 12. Defense module on.
	st, body, _ = c.call("GET", "/api/daemon/blue/status", nil, nil)
	ok(st == 200 && !strings.Contains(body, "not enabled"), "module de défense actif", body)

	// 13. Level 3: scope declared on the server, then everything in the console.
	if ana != nil {
		// #nosec G204 -- test harness: fixed program, flags from the CI command line
		out, err := exec.Command("sudo", "ghost-perimetre", "--mandate", "m-audit", "--org", "audit", "--targets", *target,
			"--operators", *user, "--providers", *user+",ana", "--clients", "ana", "--soc", "soc@audit.local", "--days", "2", "--yes").CombinedOutput()
		ok(err == nil, "ghost-perimetre : périmètre déclaré, mandat signé et publié", string(out))
		lv := map[string]string{"mandate": "m-audit", "targets": *target, "ports": "3000"}
		c.action("autorun.prepare", lv, "en attente d'approbation")
		c.action("approval.present", map[string]string{}, "")
		ana.action("approval.approve", map[string]string{"reason": "audit automatique"}, "")
		j := c.action("autorun.resume", map[string]string{"mandate": "m-audit"}, "")
		ok(strings.Contains(j.Imported, "constat") && !strings.Contains(j.Imported, "non versé") && j.Imported != "aucun constat", "niveau 3 : constats web versés dans la console", j.Imported)
	}

	fmt.Printf("\n%d failure(s)\n", failures)
	if failures > 0 {
		os.Exit(1)
	}
}

func must(err error) {
	if err != nil {
		fmt.Println("[FAIL]", err)
		os.Exit(1)
	}
}
