//go:build !windows

package winevent

import "context"

func (r Reader) follow(context.Context, Handler) error { return ErrUnsupported }
