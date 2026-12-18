// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package adlive reads an Active Directory domain live, read-only, over
// LDAPS with an account the client provides (B44). It only binds and
// searches: no modify, add, delete or extended operation is ever sent. The
// result is the ghost.idacquire.ad.v1 inventory that idacquire already
// normalises, so the identity graph and its findings are unchanged.
//
// The connection goes through the dialer GHOST gives it (egress, scope
// check); plain LDAP is refused: the bind password never leaves without TLS.
package adlive

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqtls"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/SamGhosted/SENTINEL/ghost/internal/idacquire"
	"github.com/SamGhosted/SENTINEL/ghost/internal/idgraph"
)

// Ceilings: a domain bigger than this is refused rather than half read.
const (
	maxObjects = 50000
	pageSize   = 500
)

// userAccountControl bits (MS-ADTS 2.2.16).
const (
	uacDisabled    = 0x0002
	uacServerTrust = 0x2000 // domain controller
	uacNoPreauth   = 0x400000
)

// Source is a live, read-only directory reading.
type Source struct {
	Addr       string // host:636
	ServerName string // name checked in the certificate
	RootCAs    *x509.CertPool
	Dial       func(ctx context.Context, network, addr string) (net.Conn, error)
	BindDN     string // read-only account (UPN or DN), from the vault
	Password   string
	BaseDN     string // e.g. DC=lab,DC=local
	Timeout    time.Duration
}

// Name implements idacquire.Source.
func (Source) Name() string { return "ad-live" }

// Collect implements idacquire.Source.
func (s Source) Collect(ctx context.Context) (idgraph.Export, error) {
	inv, err := s.Inventory(ctx)
	if err != nil {
		return idgraph.Export{}, err
	}
	return idacquire.NormalizeAD(inv)
}

// Inventory reads the domain and returns the ad.v1 inventory (JSON).
func (s Source) Inventory(ctx context.Context) ([]byte, error) {
	if s.Dial == nil || s.Addr == "" || s.ServerName == "" || s.BindDN == "" || s.Password == "" || s.BaseDN == "" {
		return nil, errors.New("adlive: needs a dialer, an LDAPS address, the server name, a read-only account and a base DN")
	}
	t := s.Timeout
	if t <= 0 {
		t = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	raw, err := s.Dial(ctx, "tcp", s.Addr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	tc := tls.Client(raw, pqtls.Prefer(&tls.Config{ServerName: s.ServerName, RootCAs: s.RootCAs, MinVersion: tls.VersionTLS12}))
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("adlive: TLS to %s: %w", s.ServerName, err)
	}
	c := ldap.NewConn(tc, true)
	c.Start()
	defer c.Close()
	c.SetTimeout(t)
	if err := c.Bind(s.BindDN, s.Password); err != nil {
		return nil, fmt.Errorf("adlive: bind refused: %w", err)
	}
	return read(c, s.BaseDN)
}

// directory is the part of an LDAP client adlive uses: search only.
type directory interface {
	SearchWithPaging(*ldap.SearchRequest, uint32) (*ldap.SearchResult, error)
}

type entry struct {
	ID       string `json:"id"`
	Name     string `json:"name,omitempty"`
	Entry    bool   `json:"entry,omitempty"`
	Critical bool   `json:"critical,omitempty"`
}

type membership struct {
	Member string `json:"member"`
	Group  string `json:"group"`
}

type inventory struct {
	Format      string        `json:"format"`
	Users       []entry       `json:"users"`
	Groups      []entry       `json:"groups"`
	Assets      []entry       `json:"assets"`
	Memberships []membership  `json:"memberships"`
	Controls    []interface{} `json:"controls"`
}

var attrs = []string{"objectSid", "sAMAccountName", "distinguishedName", "userAccountControl", "member", "objectClass"}

func read(d directory, base string) ([]byte, error) {
	res, err := d.SearchWithPaging(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		maxObjects+1, 0, false,
		"(|(objectCategory=person)(objectClass=group)(objectClass=computer))", attrs, nil), pageSize)
	if err != nil {
		return nil, fmt.Errorf("adlive: search: %w", err)
	}
	if len(res.Entries) > maxObjects {
		return nil, fmt.Errorf("adlive: more than %d objects", maxObjects)
	}
	inv := inventory{Format: idacquire.ADFormat, Users: []entry{}, Groups: []entry{}, Assets: []entry{}, Memberships: []membership{}, Controls: []interface{}{}}
	sid := map[string]string{} // lower DN -> SID
	type grp struct {
		id      string
		members []string
	}
	var groups []grp
	for _, e := range res.Entries {
		id, ok := sidString(e.GetRawAttributeValue("objectSid"))
		if !ok {
			continue // objects without a SID (containers) are not principals
		}
		sid[strings.ToLower(e.DN)] = id
		name := e.GetAttributeValue("sAMAccountName")
		uac, _ := strconv.ParseUint(e.GetAttributeValue("userAccountControl"), 10, 32)
		switch cls := classes(e); {
		case cls["computer"]:
			inv.Assets = append(inv.Assets, entry{ID: id, Name: name, Critical: uac&uacServerTrust != 0})
		case cls["group"]:
			inv.Groups = append(inv.Groups, entry{ID: id, Name: name})
			groups = append(groups, grp{id, e.GetAttributeValues("member")})
		case cls["user"]:
			// An enabled account without Kerberos pre-authentication is an
			// entry point: its key material can be requested by anyone.
			inv.Users = append(inv.Users, entry{ID: id, Name: name, Entry: uac&uacDisabled == 0 && uac&uacNoPreauth != 0})
		}
	}
	for _, g := range groups {
		for _, m := range g.members {
			if id, ok := sid[strings.ToLower(m)]; ok && !isAsset(inv.Assets, id) {
				inv.Memberships = append(inv.Memberships, membership{Member: id, Group: g.id})
			}
		}
	}
	for _, l := range [][]entry{inv.Users, inv.Groups, inv.Assets} {
		sort.Slice(l, func(i, j int) bool { return l[i].ID < l[j].ID })
	}
	sort.Slice(inv.Memberships, func(i, j int) bool {
		a, b := inv.Memberships[i], inv.Memberships[j]
		return a.Group+"\x00"+a.Member < b.Group+"\x00"+b.Member
	})
	return json.Marshal(inv)
}

func isAsset(as []entry, id string) bool {
	for _, a := range as {
		if a.ID == id {
			return true
		}
	}
	return false
}

func classes(e *ldap.Entry) map[string]bool {
	m := map[string]bool{}
	for _, c := range e.GetAttributeValues("objectClass") {
		m[strings.ToLower(c)] = true
	}
	return m
}

// sidString renders a binary security identifier (MS-DTYP 2.4.2) as S-1-….
func sidString(b []byte) (string, bool) {
	if len(b) < 8 || b[0] != 1 {
		return "", false
	}
	n := int(b[1])
	if n > 15 || len(b) != 8+4*n {
		return "", false
	}
	var auth uint64
	for _, x := range b[2:8] {
		auth = auth<<8 | uint64(x)
	}
	var sb strings.Builder
	sb.WriteString("S-1-" + strconv.FormatUint(auth, 10))
	for i := 0; i < n; i++ {
		sb.WriteString("-" + strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[8+4*i:])), 10))
	}
	return sb.String(), true
}
