// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqtls"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// Active Directory identity response (B24): account-disable sets the
// ACCOUNTDISABLE bit (0x2) of userAccountControl over LDAPS, through the
// egress session of the request's token, bound as the response account
// (password from the environment or a token file). The reference records
// whether the account was already disabled, so that a release never
// enables an account GHOST did not disable.

// ProtocolLDAP is the Active Directory protocol of an endpoint.
const ProtocolLDAP = "ldap"

const uacDisabled = 0x2

var samRE = regexp.MustCompile(`^([A-Za-z0-9.-]{1,64}\\)?[A-Za-z0-9._-]{1,64}$`)

// adDir is the part of an LDAP connection the response uses.
type adDir interface {
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
	Modify(*ldap.ModifyRequest) error
	Close() error
}

// adDial opens the directory of an order (replaced in tests).
var adDial = func(ctx context.Context, x *APIExecutor, o Order) (adDir, error) {
	ep := x.eps[o.Action]
	if ep.host != TargetHost && ep.host != o.Target {
		return nil, fmt.Errorf("%w: the endpoint is not the order's target", ErrAPI)
	}
	pw := ep.token
	if ep.tokenFile != "" {
		t, err := readToken(ep.tokenFile)
		if err != nil {
			return nil, fmt.Errorf("%w: token file unreadable", ErrAPI)
		}
		pw = t
	}
	sess, done, err := x.session(ctx, o)
	if err != nil {
		return nil, err
	}
	var raw net.Conn
	last := errors.New("no address in the token")
	for _, a := range o.Token.Addresses {
		ip, err := netip.ParseAddr(a)
		if err != nil {
			continue
		}
		if raw, err = sess.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(ep.port))); err == nil {
			break
		}
		last = err
	}
	if raw == nil {
		done()
		return nil, fmt.Errorf("%w: connection: %v", ErrAPI, last)
	}
	tc := tls.Client(raw, pqtls.Prefer(&tls.Config{ServerName: o.Target, RootCAs: ep.roots, MinVersion: tls.VersionTLS12}))
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		done()
		return nil, fmt.Errorf("%w: TLS: %v", ErrAPI, err)
	}
	c := ldap.NewConn(tc, true)
	c.Start()
	c.SetTimeout(x.timeout)
	if err := c.Bind(ep.bindDN, pw); err != nil {
		_ = c.Close()
		done()
		return nil, fmt.Errorf("%w: bind refused", ErrAPI)
	}
	return sessDir{c, done}, nil
}

type sessDir struct {
	*ldap.Conn
	done func()
}

func (d sessDir) Close() error { err := d.Conn.Close(); d.done(); return err }

// adUser finds the account and its userAccountControl.
func (x *APIExecutor) adUser(d adDir, o Order) (dn string, uac int, err error) {
	if !samRE.MatchString(o.Subject) {
		return "", 0, fmt.Errorf("%w: invalid account %q", ErrAPI, o.Subject)
	}
	name := o.Subject
	if i := strings.LastIndex(name, `\`); i >= 0 {
		name = name[i+1:]
	}
	res, err := d.Search(ldap.NewSearchRequest(x.eps[o.Action].base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 30, false,
		"(&(objectCategory=person)(sAMAccountName="+ldap.EscapeFilter(name)+"))", []string{"userAccountControl"}, nil))
	if err != nil {
		return "", 0, fmt.Errorf("%w: search: %v", ErrAPI, err)
	}
	if len(res.Entries) != 1 {
		return "", 0, fmt.Errorf("%w: %d accounts named %q", ErrAPI, len(res.Entries), name)
	}
	uac, err = strconv.Atoi(res.Entries[0].GetAttributeValue("userAccountControl"))
	if err != nil {
		return "", 0, fmt.Errorf("%w: unreadable userAccountControl", ErrAPI)
	}
	return res.Entries[0].DN, uac, nil
}

func setUAC(d adDir, dn string, uac int) error {
	m := ldap.NewModifyRequest(dn, nil)
	m.Replace("userAccountControl", []string{strconv.Itoa(uac)})
	if err := d.Modify(m); err != nil {
		return fmt.Errorf("%w: modify: %v", ErrAPI, err)
	}
	return nil
}

// adMember reports whether the account dn is a direct member of the group.
func (x *APIExecutor) adMember(d adDir, o Order, dn string) (bool, error) {
	g := x.eps[o.Action].group
	res, err := d.Search(ldap.NewSearchRequest(g, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 30, false,
		"(member="+ldap.EscapeFilter(dn)+")", []string{"cn"}, nil))
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return false, fmt.Errorf("%w: group not found", ErrAPI)
		}
		return false, fmt.Errorf("%w: search: %v", ErrAPI, err)
	}
	return len(res.Entries) == 1, nil
}

func (x *APIExecutor) setMember(d adDir, o Order, dn string, add bool) error {
	m := ldap.NewModifyRequest(x.eps[o.Action].group, nil)
	if add {
		m.Add("member", []string{dn})
	} else {
		m.Delete("member", []string{dn})
	}
	if err := d.Modify(m); err != nil {
		return fmt.Errorf("%w: modify: %v", ErrAPI, err)
	}
	return nil
}

func (x *APIExecutor) adApply(ctx context.Context, o Order) (Receipt, error) {
	d, err := adDial(ctx, x, o)
	if err != nil {
		return Receipt{}, err
	}
	defer func() { _ = d.Close() }()
	dn, uac, err := x.adUser(d, o)
	if err != nil {
		return Receipt{}, err
	}
	ref := "ad:" + o.RequestID[len(o.RequestID)-min(len(o.RequestID), 40):]
	if o.Action == ActionPrivilegeRemove {
		in, err := x.adMember(d, o, dn)
		if err != nil {
			return Receipt{}, err
		}
		if !in {
			ref += ":was" // not a member: nothing to put back
		} else if err := x.setMember(d, o, dn, false); err != nil {
			return Receipt{}, err
		}
		return Receipt{Ref: ref, ExpiresAt: x.clock.Now().UTC().Add(o.Duration)}, nil
	}
	if uac&uacDisabled != 0 {
		ref += ":was"
	} else if err := setUAC(d, dn, uac|uacDisabled); err != nil {
		return Receipt{}, err
	}
	return Receipt{Ref: ref, ExpiresAt: x.clock.Now().UTC().Add(o.Duration)}, nil
}

func (x *APIExecutor) adRelease(ctx context.Context, o Order) error {
	if strings.HasSuffix(o.Release, ":was") {
		return nil // disabled before GHOST: left as found
	}
	d, err := adDial(ctx, x, o)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	dn, uac, err := x.adUser(d, o)
	if err != nil {
		return err
	}
	if o.Action == ActionPrivilegeRemove {
		in, err := x.adMember(d, o, dn)
		if err != nil || in {
			return err
		}
		return x.setMember(d, o, dn, true)
	}
	if uac&uacDisabled == 0 {
		return nil
	}
	return setUAC(d, dn, uac&^uacDisabled)
}

func (x *APIExecutor) adVerify(ctx context.Context, o Order, _ Receipt) (bool, error) {
	d, err := adDial(ctx, x, o)
	if err != nil {
		return false, err
	}
	defer func() { _ = d.Close() }()
	dn, uac, err := x.adUser(d, o)
	if err != nil {
		return false, err
	}
	if o.Action == ActionPrivilegeRemove {
		in, err := x.adMember(d, o, dn)
		return !in, err
	}
	return uac&uacDisabled != 0, nil
}
