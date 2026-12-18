// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package sshaudit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

const maxEvidence = 32 << 20

// Rules. One per weakness category found in the service's own algorithm
// lists; never more than one of each per service, however many algorithms of
// that category it offers.
const (
	RuleLegacyProtocol  = "SSHAUDIT-LEGACY-PROTOCOL" // SSH-1.x: fundamentally broken, not just deprecated
	RuleWeakKeyExchange = "SSHAUDIT-WEAK-KEX"        // no algorithm beyond the deprecated ones
	RuleWeakHostKey     = "SSHAUDIT-WEAK-HOST-KEY"   // ssh-dss, or ssh-rsa with no modern alternative
	RuleWeakCipher      = "SSHAUDIT-WEAK-CIPHER"     // CBC mode, RC4/arcfour, 3DES, "none"
	RuleWeakMAC         = "SSHAUDIT-WEAK-MAC"        // MD5, or SHA-1 without encrypt-then-MAC, or "none"
)

// Findings is the adapter to the common representation (§13). It reads the
// report this engine produced (Result.Evidence) and leaves it untouched. A
// service that was identified but whose key-exchange negotiation could not
// be read yields no weakness finding (nothing was learned): the honest note
// is in the evidence, not asserted as a finding. The run is always Complete:
// the engine halts fail closed (no evidence is produced) rather than return
// a partial sweep.
func Findings(evidence []byte) (finding.Batch, error) {
	if len(evidence) == 0 || len(evidence) > maxEvidence {
		return finding.Batch{}, errors.New("sshaudit: evidence is empty or too large")
	}
	var rep Report
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return finding.Batch{}, fmt.Errorf("sshaudit: not an sshaudit report: %w", err)
	}
	if rep.Format != ReportFormat {
		return finding.Batch{}, errors.New("sshaudit: not an sshaudit report")
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	out := []finding.Finding{}
	for hi, h := range rep.Hosts {
		for si, s := range h.Services {
			target := fmt.Sprintf("%s:%d/%s", h.Address, s.Port, s.Protocol)
			ptr := fmt.Sprintf("/hosts/%d/services/%d", hi, si)
			for _, w := range weaknesses(s) {
				fd, err := finding.New(finding.Draft{
					Engine: Name, Technique: Technique, Target: target, Rule: w.rule,
					Title: w.title, Severity: w.severity, Confidence: finding.Confirmed,
					// Key: the rule already identifies the weakness category;
					// the finding stays identified across runs while the
					// category applies, whichever algorithms trigger it.
					Key: "",
					EvidenceOf: finding.Evidence{
						Ref:    finding.Ref(repSHA, ptr),
						SHA256: finding.Digest(evidenceExcerpt(s)),
					},
					ObservedAt: rep.GeneratedAt,
				})
				if err != nil {
					return finding.Batch{}, err
				}
				out = append(out, fd)
			}
		}
	}
	finding.Sort(out)
	return finding.Batch{Findings: out, Complete: true}, nil
}

func evidenceExcerpt(s Service) string {
	b, _ := json.Marshal(s)
	return string(b)
}

type weakness struct {
	rule     string
	title    string
	severity finding.Severity
}

// weaknesses evaluates one service's own algorithm lists. A service whose
// key-exchange negotiation was not read (Note explains why) yields nothing:
// the engine makes no claim about what it never saw.
func weaknesses(s Service) []weakness {
	var out []weakness
	if s.Identified && s.ProtocolVersion != "" && !strings.HasPrefix(s.ProtocolVersion, "2.") {
		out = append(out, weakness{RuleLegacyProtocol, "Legacy SSH protocol version offered (not SSH 2.0)", finding.High})
	}
	if !s.KexInitRead {
		return out
	}
	if len(s.KexAlgorithms) > 0 && !hasAny(s.KexAlgorithms, modernKex) {
		out = append(out, weakness{RuleWeakKeyExchange, "No modern key-exchange algorithm offered (only deprecated groups)", finding.Medium})
	}
	if hasAny(s.ServerHostKeyAlgorithms, []string{"ssh-dss"}) {
		out = append(out, weakness{RuleWeakHostKey, "Deprecated DSA host key algorithm offered (ssh-dss)", finding.High})
	} else if hasAny(s.ServerHostKeyAlgorithms, []string{"ssh-rsa"}) && !hasAny(s.ServerHostKeyAlgorithms, modernHostKey) {
		out = append(out, weakness{RuleWeakHostKey, "Only SHA-1-based RSA host key algorithm offered (ssh-rsa), no modern alternative", finding.Medium})
	}
	for _, dir := range [][]string{s.EncryptionAlgorithmsClientToServer, s.EncryptionAlgorithmsServerToClient} {
		if hasAny(dir, weakCiphers) {
			out = append(out, weakness{RuleWeakCipher, "Weak or deprecated cipher offered (CBC mode, RC4/arcfour, 3DES or none)", finding.Medium})
			break
		}
	}
	for _, dir := range [][]string{s.MacAlgorithmsClientToServer, s.MacAlgorithmsServerToClient} {
		if hasAny(dir, weakMACs) {
			out = append(out, weakness{RuleWeakMAC, "Weak MAC algorithm offered (MD5, plain SHA-1 without encrypt-then-MAC, or none)", finding.Medium})
			break
		}
	}
	return out
}

func hasAny(list, names []string) bool {
	for _, n := range list {
		for _, w := range names {
			if n == w {
				return true
			}
		}
	}
	return false
}

// modernKex: post-quantum hybrids and elliptic-curve/finite-field groups
// with at least SHA-256. Absence of all of these (while something else was
// offered) means only deprecated groups remain.
var modernKex = []string{
	"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
	"mlkem768x25519-sha256", "mlkem1024nistp384-sha384",
	"curve25519-sha256", "curve25519-sha256@libssh.org",
	"curve448-sha512",
	"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
	"diffie-hellman-group14-sha256", "diffie-hellman-group15-sha512", "diffie-hellman-group16-sha512",
	"diffie-hellman-group17-sha512", "diffie-hellman-group18-sha512",
	"diffie-hellman-group-exchange-sha256",
}

// modernHostKey: signature algorithms that do not rely on a SHA-1 signature.
var modernHostKey = []string{
	"rsa-sha2-256", "rsa-sha2-512",
	"ssh-ed25519", "ssh-ed448",
	"ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
	"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
}

// weakCiphers: no forward-secrecy or structurally broken stream/block modes.
var weakCiphers = []string{
	"none", "3des-cbc",
	"aes128-cbc", "aes192-cbc", "aes256-cbc", "blowfish-cbc", "cast128-cbc", "rijndael-cbc@lysator.liu.se",
	"arcfour", "arcfour128", "arcfour256",
	"des-cbc", "des",
}

// weakMACs: broken hashes, or SHA-1 without encrypt-then-MAC (which at least
// authenticates before decrypting), or none.
var weakMACs = []string{
	"none",
	"hmac-md5", "hmac-md5-96", "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com",
	"hmac-sha1", "hmac-sha1-96",
}
