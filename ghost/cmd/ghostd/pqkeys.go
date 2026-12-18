// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"flag"
	"fmt"
	"io"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"github.com/SamGhosted/SENTINEL/ghost/internal/updater"
)

// Labels deriving each use's hybrid key from its stored Ed25519 key
// (pqsig.FromEd25519): one key file, one post-quantum key per use.
const (
	labelRelease  = "ghost.release.mldsa65.v1"
	labelIntel    = "ghost.intel.mldsa65.v1"
	labelApproval = "ghost.approval.mldsa65.v1"
)

var pqLabels = map[string]string{"release": labelRelease, "intel": labelIntel, "approval": labelApproval, "updater": updater.HybridLabel, "agent-release": labelAgentRelease}

// signFor signs msg post-quantum (Ed25519 + ML-DSA-65, under context) with
// the hybrid key derived from priv, or with Ed25519 alone when classical
// is set (only for verifiers not yet migrated).
func signFor(priv ed25519.PrivateKey, label, context string, msg []byte, classical bool) ([]byte, error) {
	if classical {
		return ed25519.Sign(priv, msg), nil
	}
	k, err := pqsig.FromEd25519(priv, label)
	if err != nil {
		return nil, err
	}
	return k.Sign(context, msg)
}

// publicFor is the public key verifiers must trust for that use.
func publicFor(priv ed25519.PrivateKey, label string, classical bool) ([]byte, error) {
	if classical {
		return priv.Public().(ed25519.PublicKey), nil
	}
	k, err := pqsig.FromEd25519(priv, label)
	if err != nil {
		return nil, err
	}
	return k.Public().Bytes(), nil
}

// cmdPQKey prints the hybrid public key to trust for a signing key.
//
//	ghostd pqkey -key FILE -use release|intel|approval|updater|agent-release
func cmdPQKey(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pqkey", flag.ContinueOnError)
	fs.SetOutput(stderr)
	key := fs.String("key", "", "base64 Ed25519 private key `file`")
	use := fs.String("use", "", "release, intel, approval, updater or agent-release")
	asPEM := fs.Bool("pem", false, "print a PEM block (for a trusted keys file, e.g. the agents')")
	if fs.Parse(args) != nil || *key == "" || pqLabels[*use] == "" {
		return exitUsage
	}
	priv, err := readKey(*key)
	if err != nil {
		return fail(stderr, err)
	}
	pub, err := publicFor(priv, pqLabels[*use], false)
	if err != nil {
		return fail(stderr, err)
	}
	if *asPEM {
		b, err := audit.MarshalAnyPublicKeyPEM(pub)
		if err != nil {
			return fail(stderr, err)
		}
		_, _ = stdout.Write(b)
		return exitOK
	}
	fmt.Fprintf(stdout, "%s\n", base64.StdEncoding.EncodeToString(pub))
	return exitOK
}
