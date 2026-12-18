// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqtls"
	"os"
	"regexp"
	"time"
)

// Syslog over mutual TLS (RFC 5425, §4.1.1 of the November 2026 report).
//
// The plain UDP and TCP listeners only know a sender by its address, which a
// UDP sender can forge. Over TLS, every sensor (a Fluent Bit or OpenTelemetry
// Collector agent, which keeps its own disk buffer during a network cut)
// presents a client certificate issued by the client CA the administrator
// chose. GHOST accepts a connection only when:
//   - the certificate chains to that CA, is within its validity period and
//     is meant for client authentication (crypto/tls verifies it);
//   - its identity (first DNS name, else common name) is a declared sensor;
//   - its address is in the allowed senders (defence in depth).
//
// Every event read on the connection then carries the sensor identity
// (attribute "sensor"): an event is bound to the sensor that delivered it,
// whatever host it claims to be about. Revocation is by removing the sensor
// from the declared list (or rotating the CA): no CRL or OCSP is fetched.

var sensorRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)

// tlsHandshakeTimeout bounds the handshake of one connection.
const tlsHandshakeTimeout = 10 * time.Second

// ServerTLS builds the TLS configuration of a syslog listener: the server
// certificate and key, and the CA that issues the sensors' certificates.
func ServerTLS(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("connect: TLS server certificate: %w", err)
	}
	pem, err := os.ReadFile(clientCAFile) // #nosec G304 -- the administrator's file
	if err != nil {
		return nil, fmt.Errorf("connect: TLS client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("connect: TLS client CA: no certificate found")
	}
	return pqtls.Strict(&tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}), nil
}

// sensorOf returns the identity of a verified client certificate.
func sensorOf(cs tls.ConnectionState) (string, bool) {
	if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
		return "", false
	}
	c := cs.PeerCertificates[0]
	id := c.Subject.CommonName
	if len(c.DNSNames) > 0 {
		id = c.DNSNames[0]
	}
	return id, sensorRE.MatchString(id)
}
