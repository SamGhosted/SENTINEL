// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package enforce

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Cloudflare blocks addresses with the zone's IP Access Rules
// (POST/DELETE /zones/{zone}/firewall/access_rules/rules). The API token
// must be limited to "Zone > Firewall Services > Edit" on that zone.
type Cloudflare struct {
	Zone   string
	Token  string
	Base   string // default https://api.cloudflare.com/client/v4
	Client *http.Client
}

var cfZoneRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// NewCloudflare checks the zone identifier and the token.
func NewCloudflare(zone, token string) (*Cloudflare, error) {
	if !cfZoneRE.MatchString(zone) {
		return nil, errors.New("enforce: cloudflare: the zone identifier is 32 hexadecimal characters")
	}
	if len(token) < 20 || strings.ContainsAny(token, " \t\r\n") {
		return nil, errors.New("enforce: cloudflare: invalid API token")
	}
	return &Cloudflare{Zone: zone, Token: token, Base: "https://api.cloudflare.com/client/v4",
		Client: &http.Client{Timeout: 20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (*Cloudflare) Name() string { return "cloudflare" }

type cfAnswer struct {
	Success bool `json:"success"`
	Result  struct {
		ID string `json:"id"`
	} `json:"result"`
	Errors []struct {
		Code int `json:"code"`
	} `json:"errors"`
}

func (c *Cloudflare) do(ctx context.Context, method, path string, body any) (int, cfAnswer, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, rd) // #nosec G704 -- Cloudflare API base URL fixed in the code; only the zone id comes from the operator's configuration
	if err != nil {
		return 0, cfAnswer{}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Client.Do(req) // #nosec G704 -- Cloudflare API base URL fixed in the code; only the zone id comes from the operator's configuration
	if err != nil {
		return 0, cfAnswer{}, errors.New("cloudflare unreachable")
	}
	defer func() { _ = resp.Body.Close() }()
	var a cfAnswer
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&a)
	return resp.StatusCode, a, nil
}

// Block creates a "block" IP access rule.
func (c *Cloudflare) Block(ctx context.Context, p netip.Prefix, note string) (string, error) {
	target := "ip"
	value := p.Addr().String()
	if p.Addr().Is6() && p.Bits() != 128 {
		target, value = "ip6", p.String()
	}
	st, a, err := c.do(ctx, http.MethodPost, "/zones/"+c.Zone+"/firewall/access_rules/rules", map[string]any{
		"mode": "block", "configuration": map[string]string{"target": target, "value": value}, "notes": note})
	if err != nil {
		return "", err
	}
	if st/100 != 2 || !a.Success || a.Result.ID == "" {
		return "", fmt.Errorf("cloudflare refused the rule (status %d)", st)
	}
	return a.Result.ID, nil
}

// Unblock deletes the rule (404: already gone).
func (c *Cloudflare) Unblock(ctx context.Context, ref string) error {
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(ref) {
		return errors.New("invalid cloudflare rule id")
	}
	st, _, err := c.do(ctx, http.MethodDelete, "/zones/"+c.Zone+"/firewall/access_rules/rules/"+ref, nil)
	if err != nil {
		return err
	}
	if st/100 == 2 || st == http.StatusNotFound {
		return nil
	}
	return fmt.Errorf("cloudflare refused the deletion (status %d)", st)
}

// DenyList keeps the blocked addresses in a file the web server or the WAF
// reads, then runs an optional reload command (fixed argument list, no
// shell). Formats:
//   - "nginx":  one "deny ADDRESS;" line each, for an include in a
//     server or location block;
//   - "plain":  one address per line, for ModSecurity or Coraza
//     (SecRule REMOTE_ADDR "@ipMatchFromFile /path" "id:…,deny,status:403")
//     or any tool reading an IP list.
type DenyList struct {
	Path   string
	Format string
	Reload []string // e.g. ["/usr/sbin/nginx", "-s", "reload"]; empty: none
	mu     sync.Mutex
	set    map[string]bool
}

// NewDenyList checks the format and loads the file if it exists.
func NewDenyList(path, format string, reload []string) (*DenyList, error) {
	if format != "nginx" && format != "plain" {
		return nil, errors.New("enforce: deny list format must be nginx or plain")
	}
	if path == "" {
		return nil, errors.New("enforce: deny list path required")
	}
	d := &DenyList{Path: path, Format: format, Reload: reload, set: map[string]bool{}}
	if raw, err := os.ReadFile(path); err == nil { // #nosec G304 -- deny list path from the bridge's configuration
		for _, l := range strings.Split(string(raw), "\n") {
			l = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(l), "deny "), ";"))
			if a, err := netip.ParseAddr(l); err == nil {
				d.set[a.String()] = true
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return d, nil
}

func (d *DenyList) Name() string { return "denylist-" + d.Format }

func (d *DenyList) write(ctx context.Context) error {
	addrs := make([]string, 0, len(d.set))
	for a := range d.set {
		addrs = append(addrs, a)
	}
	sort.Strings(addrs)
	var b strings.Builder
	b.WriteString("# Managed by ghost-enforce: do not edit by hand.\n")
	for _, a := range addrs {
		if d.Format == "nginx" {
			fmt.Fprintf(&b, "deny %s;\n", a)
		} else {
			b.WriteString(a + "\n")
		}
	}
	tmp := d.Path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o644); err != nil { // #nosec G306 G703 -- read by the web server
		return err
	}
	if err := os.Rename(tmp, d.Path); err != nil { // #nosec G703 -- deny list path from the bridge's configuration
		return err
	}
	if len(d.Reload) > 0 {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(cctx, d.Reload[0], d.Reload[1:]...).CombinedOutput(); err != nil { // #nosec G204 G702 -- fixed by the administrator
			return fmt.Errorf("reload failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// Block adds the address.
func (d *DenyList) Block(ctx context.Context, p netip.Prefix, _ string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	a := p.Addr().String()
	d.set[a] = true
	if err := d.write(ctx); err != nil {
		delete(d.set, a)
		return "", err
	}
	return a, nil
}

// Unblock removes the address.
func (d *DenyList) Unblock(ctx context.Context, ref string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.set[ref] {
		return nil
	}
	delete(d.set, ref)
	if err := d.write(ctx); err != nil {
		d.set[ref] = true
		return err
	}
	return nil
}
