// Command e2e is the user audit of an installed GHOST (labo/ci/e2e/run.sh):
// it signs in to the console like a person (password + TOTP), then uses the
// console's buttons through its API, exactly as the web page does, and
// reports each step as OK or FAIL with the console's own message. It never
// runs a GHOST program itself: what fails here fails for a user.
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"regexp"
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
	pw := regexp.MustCompile(`Mot de passe \(affiché une seule fois\) : (\S+)`).FindSubmatch(raw)
	uri := regexp.MustCompile(`otpauth://\S+`).Find(raw)
	if pw == nil || uri == nil {
		fmt.Println("[FAIL] the installer did not show the password and the TOTP link")
		os.Exit(1)
	}
	key, err := otp.NewKeyFromURL(string(uri))
	must(err)
	pool := x509.NewCertPool()
	pem, err := os.ReadFile(*ca)
	must(err)
	pool.AppendCertsFromPEM(pem)
	jar, _ := cookiejar.New(nil)
	c := &client{base: *url, h: &http.Client{Jar: jar, Timeout: 60 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}}

	// 1. Sign in.
	codeNow, _ := totp.GenerateCode(key.Secret(), time.Now())
	var who struct{ User, Role, CSRF string }
	st, body, err := c.call("POST", "/api/login", map[string]string{"User": *user, "Password": string(pw[1]), "Code": codeNow}, &who)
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
	c.action("bases.update", map[string]string{}, "blocked:éditeur de bases signées")

	// 7. Vault and collection.
	if *sshKey != "" {
		k, err := os.ReadFile(*sshKey)
		must(err)
		c.action("vault.add", map[string]string{"id": "ssh-audit", "kind": "ssh", "scope": net, "user": *sshUser, "secret": string(k)}, "")
		c.action("vault.list", map[string]string{}, "ssh-audit")
		c.action("collect.run", map[string]string{}, "")
	}

	// 8. Passive listening.
	if *iface != "" {
		c.action("listen.run", map[string]string{"iface": *iface, "duration": "1m"}, "blocked:CAP_NET_RAW")
	}

	// 9. Apicu agent.
	c.action("agent.install", map[string]string{"id": "audit-web", "upstream": "http://" + *target + ":8080", "hub": "https://" + *target + ":8443"}, "")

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
