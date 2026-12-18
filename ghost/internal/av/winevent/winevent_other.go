// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build !windows

package winevent

import "context"

func (r Reader) follow(context.Context, Handler) error { return ErrUnsupported }
