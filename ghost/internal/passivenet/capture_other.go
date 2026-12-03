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
