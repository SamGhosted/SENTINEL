// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ldapaudit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"syscall"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/netinv"
)

// RootDSE attributes the engine asks for: a directory's own advertised
// capabilities, meant to be readable without authentication (RFC 4512 §5.1).
var rootDSEAttrs = []string{
	"supportedLDAPVersion", "supportedSASLMechanisms",
	"supportedExtension", "supportedControl", "namingContexts",
}

// startTLSOID is the LDAP extended operation that offers transport security
// (RFC 4511 §4.14). Its presence in supportedExtension says the server can be
// asked to upgrade a plaintext connection to TLS.
const startTLSOID = "1.3.6.1.4.1.1466.20037"

// probe makes one connection and performs a credential-less RootDSE query:
// an anonymous LDAPv3 bind (no name, no password — RFC 4513 §5.1.1) followed
// by a base-object search of the empty DN for the server's own capability
// attributes. It writes nothing to the directory and reads only what the
// server publishes about itself; the connection is then closed.
func probe(ctx context.Context, d netinv.Dialer, host string, port int, env netinv.ProbeEnv) (netinv.Result, error) {
	dctx, cancel := context.WithTimeout(ctx, env.ConnectTimeout)
	defer cancel()
	conn, err := d.DialContext(dctx, "tcp", netinv.Address(host, port))
	if err != nil {
		if netinv.Fatal(ctx, err) {
			return netinv.Result{}, fmt.Errorf("ldapaudit: %w", err)
		}
		if errors.Is(err, syscall.ECONNREFUSED) {
			return netinv.Result{State: netinv.Closed}, nil
		}
		return netinv.Result{State: netinv.NoResponse}, nil
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(env.ConnectTimeout + env.ReadTimeout))

	svc := Service{Port: port, Protocol: "tcp"}

	// 1. Anonymous bind (message id 1).
	if _, err := conn.Write(bindAnonymous(1)); err != nil {
		return observe(ctx, svc, "could not send the bind request", err)
	}
	bindMsg, err := readMessage(conn)
	if err != nil {
		return observe(ctx, svc, "no LDAP bind response", err)
	}
	code, op, ok := responseCode(bindMsg, appBindResponse)
	if !ok {
		// Not an LDAP bind response: the port speaks something else.
		return netinv.Result{State: netinv.Open, Service: withNote(svc, "no LDAP bind response read")}, nil
	}
	svc.Identified = true
	svc.AnonymousBindAllowed = code == 0
	svc.BindResultCode = code
	_ = op

	// 2. RootDSE search (message id 2). Attempted whatever the bind returned:
	// a server that discloses its RootDSE to a credential-less connection is
	// what we want to observe. A server that refuses answers with no entry,
	// which we record as "capabilities not read" and about which we then make
	// no claim.
	if _, err := conn.Write(searchRootDSE(2)); err != nil {
		return netinv.Result{State: netinv.Open, Identified: true, Service: withNote(svc, "could not send the RootDSE search")}, nil
	}
	if err := readSearch(conn, &svc); err != nil && netinv.Fatal(ctx, err) {
		return netinv.Result{}, fmt.Errorf("ldapaudit: %w", err)
	}
	return netinv.Result{State: netinv.Open, Identified: true, Service: svc}, nil
}

func observe(ctx context.Context, svc Service, note string, err error) (netinv.Result, error) {
	if netinv.Fatal(ctx, err) {
		return netinv.Result{}, fmt.Errorf("ldapaudit: %w", err)
	}
	return netinv.Result{State: netinv.Open, Service: withNote(svc, note+": "+netinv.OneLine(err.Error()))}, nil
}

func withNote(svc Service, note string) Service {
	svc.Note = netinv.OneLine(note)
	return svc
}

// readSearch reads SearchResultEntry messages until SearchResultDone, filling
// svc with the RootDSE attributes the server returned.
func readSearch(conn io.Reader, svc *Service) error {
	for i := 0; i < 64; i++ { // a RootDSE answer is one entry then done
		msg, err := readMessage(conn)
		if err != nil {
			return err
		}
		elems, err := children(msg)
		if err != nil || len(elems) < 2 {
			return errors.New("ldapaudit: malformed LDAP message")
		}
		op := elems[1]
		switch op.tag {
		case appSearchResultEntry:
			fillFromEntry(op.content, svc)
		case appSearchResultDone:
			return nil
		default:
			return nil // unexpected op: stop, keep what we have
		}
	}
	return nil
}

// fillFromEntry reads a SearchResultEntry's attributes into svc.
func fillFromEntry(content []byte, svc *Service) {
	elems, err := children(content)
	if err != nil || len(elems) < 2 {
		return
	}
	attrs, err := children(elems[1].content) // PartialAttributeList SEQUENCE OF
	if err != nil {
		return
	}
	svc.CapabilitiesRead = true
	for _, a := range attrs {
		pa, err := children(a.content)
		if err != nil || len(pa) < 2 {
			continue
		}
		name := netinv.OneLine(string(pa[0].content))
		vals := attributeValues(pa[1].content)
		switch name {
		case "supportedLDAPVersion":
			svc.SupportedVersions = vals
		case "supportedSASLMechanisms":
			svc.SASLMechanisms = vals
		case "supportedExtension":
			svc.Extensions = vals
			for _, oid := range vals {
				if oid == startTLSOID {
					svc.StartTLSAdvertised = true
				}
			}
		case "supportedControl":
			svc.ControlCount = len(vals)
		case "namingContexts":
			svc.NamingContextCount = len(vals)
		}
	}
}

// attributeValues reads a SET OF OCTET STRING (bounded, sanitized, sorted).
func attributeValues(content []byte) []string {
	vals, err := children(content)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		if len(out) >= 64 {
			break
		}
		out = append(out, netinv.OneLine(string(v.content)))
	}
	sort.Strings(out)
	return out
}

// responseCode parses an LDAPMessage whose protocolOp has the wanted tag and
// returns its LDAPResult resultCode.
func responseCode(msg []byte, wantOp byte) (code int, op berElem, ok bool) {
	elems, err := children(msg)
	if err != nil || len(elems) < 2 || elems[1].tag != wantOp {
		return 0, berElem{}, false
	}
	parts, err := children(elems[1].content)
	if err != nil || len(parts) < 1 || parts[0].tag != tagEnumerated {
		return 0, berElem{}, false
	}
	c, ok := asInt(parts[0].content)
	if !ok {
		return 0, berElem{}, false
	}
	return c, elems[1], true
}

// readMessage reads one LDAPMessage (an outer SEQUENCE) from conn and returns
// its content bytes. The length is bounded before any allocation.
func readMessage(conn io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != tagSequence {
		return nil, fmt.Errorf("ldapaudit: not an LDAP message (tag 0x%02x)", hdr[0])
	}
	length := int(hdr[1])
	if hdr[1] >= 0x80 {
		n := int(hdr[1] & 0x7f)
		if n == 0 || n > 4 {
			return nil, errors.New("ldapaudit: bad LDAP message length")
		}
		lb := make([]byte, n)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return nil, err
		}
		length = 0
		for _, b := range lb {
			length = length<<8 | int(b)
		}
	}
	if length < 2 || length > maxBERLen {
		return nil, fmt.Errorf("ldapaudit: LDAP message length %d out of bounds", length)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	return body, nil
}

// --- message builders ----------------------------------------------------

// bindAnonymous builds an anonymous simple BindRequest (LDAPv3, empty name,
// empty password — RFC 4511 §4.2, RFC 4513 §5.1.1).
func bindAnonymous(id int) []byte {
	bind := tlv(appBindRequest, concat(
		encInt(tagInteger, 3),     // version
		octet(tagOctetString, ""), // name
		octet(ctxSimpleAuth, ""),  // simple authentication, empty
	))
	return seq(encInt(tagInteger, id), bind)
}

// searchRootDSE builds a base-object search of the empty DN for the RootDSE
// capability attributes, present filter "(objectClass=*)" (RFC 4511 §4.5.1).
func searchRootDSE(id int) []byte {
	var attrList []byte
	for _, a := range rootDSEAttrs {
		attrList = append(attrList, octet(tagOctetString, a)...)
	}
	search := tlv(appSearchRequest, concat(
		octet(tagOctetString, ""),              // baseObject: the empty DN (RootDSE)
		encInt(tagEnumerated, 0),               // scope: baseObject
		encInt(tagEnumerated, 0),               // derefAliases: neverDerefAliases
		encInt(tagInteger, 0),                  // sizeLimit
		encInt(tagInteger, 10),                 // timeLimit (seconds)
		boolDER(false),                         // typesOnly
		octet(ctxPresentFilter, "objectClass"), // present filter
		tlv(tagSequence, attrList),             // attributes
	))
	return seq(encInt(tagInteger, id), search)
}

func boolDER(b bool) []byte {
	v := byte(0x00)
	if b {
		v = 0xff
	}
	return []byte{0x01, 0x01, v} // BOOLEAN
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
