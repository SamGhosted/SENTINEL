// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package smbaudit

import "testing"

// FuzzParseResponses feeds arbitrary bytes to the parsers that read untrusted
// data off the wire. They must never panic; they either parse or return an
// error.
func FuzzParseResponses(f *testing.F) {
	f.Add(smb2NegResp(0x0302, signingEnabled|signingRequired))
	f.Add(smb2NegResp(0x0210, signingEnabled))
	f.Add(append([]byte{0xFF, 'S', 'M', 'B', smb1NegotiateCmd}, make([]byte, 30)...))
	f.Add([]byte{})
	f.Add([]byte{0xFE, 'S', 'M', 'B'})
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = parseSMB2Negotiate(data)
		_ = isSMB1NegotiateResponse(data)
	})
}
