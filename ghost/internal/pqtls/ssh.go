// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package pqtls

import "golang.org/x/crypto/ssh"

// SSHKeyExchanges puts the post-quantum hybrid exchange first
// (mlkem768x25519-sha256), then classical ones so GHOST can still reach a
// client server that lacks it; the audit engines report that server as not
// ready (A8).
var SSHKeyExchanges = []string{
	ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519,
	ssh.KeyExchangeECDHP256, ssh.KeyExchangeECDHP384, ssh.KeyExchangeECDHP521,
	ssh.KeyExchangeDH16SHA512, ssh.KeyExchangeDH14SHA256,
}

// SSH sets the key exchange order of an SSH client configuration.
func SSH(c *ssh.ClientConfig) *ssh.ClientConfig {
	c.KeyExchanges = append([]string(nil), SSHKeyExchanges...)
	return c
}
