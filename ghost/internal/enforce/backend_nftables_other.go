// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build !linux

package enforce

import (
	"context"
	"errors"
	"net/netip"
)

// NFTables is only available on Linux.
type NFTables struct{ Table string }

var errNoNFT = errors.New("enforce: the nftables backend is only available on Linux")

// NewNFTables refuses outside Linux.
func NewNFTables(string) (*NFTables, error)                                   { return nil, errNoNFT }
func (*NFTables) Name() string                                                { return "nftables" }
func (*NFTables) Block(context.Context, netip.Prefix, string) (string, error) { return "", errNoNFT }
func (*NFTables) Unblock(context.Context, string) error                       { return errNoNFT }
func (*NFTables) Remove() error                                               { return errNoNFT }
