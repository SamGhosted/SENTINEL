// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package webcheck

import (
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

type fixedClock time.Time

func (c fixedClock) Now() time.Time { return time.Time(c) }

func fixed(t time.Time) Clock { return fixedClock(t) }

func modelToken() model.ExecutionToken {
	return model.ExecutionToken{RequestID: "other", RequestDigest: [32]byte{1}}
}
