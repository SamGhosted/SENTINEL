// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package idacquire_test

import (
	"encoding/json"
	"strconv"

	"github.com/SamGhosted/SENTINEL/ghost/internal/idgraph"
)

func marshal(e idgraph.Export) ([]byte, error) { return json.Marshal(e) }

func itoa(i int) string { return strconv.Itoa(i) }
