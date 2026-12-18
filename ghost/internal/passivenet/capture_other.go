// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build !linux

package passivenet

import (
	"context"
	"errors"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/inventory"
	"github.com/SamGhosted/SENTINEL/ghost/internal/oui"
)

// Listen is only available on Linux.
func Listen(context.Context, string, time.Duration, oui.Table) (int, []inventory.Observation, error) {
	return 0, nil, errors.New("passivenet: passive listening needs Linux")
}
