// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package api

import "bytes"

func bytesReader(b []byte) *bytes.Reader { return bytes.NewReader(b) }
