// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/hunt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/store"
)

// Operations of the threat hunting (palier D4).
const (
	OpBlueHuntSave      = "blue.hunt.save"
	OpBlueHuntRetire    = "blue.hunt.retire"
	OpBlueHuntList      = "blue.hunt.list"
	OpBlueHuntRun       = "blue.hunt.run"
	OpBlueHuntTemplates = "blue.hunt.templates"
)

// HuntSubdir holds the book of hypotheses inside the data directory.
const HuntSubdir = "blue-hunts"

// BlueHuntRef names a hypothesis.
type BlueHuntRef struct {
	ID string `json:"id"`
}

// BlueHuntListRequest filters the listing.
type BlueHuntListRequest struct {
	Org     string `json:"org,omitempty"`
	Retired bool   `json:"retired,omitempty"`
}

// openHunts opens the book; without the event store, hypotheses can be
// written but not run.
func (s *Server) openHunts(st *store.Store) (*hunt.Book, error) {
	cfg := hunt.Config{Dir: filepath.Join(s.cfg.DataDir, HuntSubdir), Journal: s.blueJournal, Clock: s.clock}
	if st != nil {
		cfg.Store = st
	}
	return hunt.Open(cfg)
}

func (s *Server) huntBook(ctx context.Context, who string) (*hunt.Book, error) {
	if _, err := s.requireBlue(ctx, who); err != nil {
		return nil, err
	}
	if s.hunts == nil {
		return nil, errors.New("blue hunting is not available")
	}
	return s.hunts, nil
}

func (s *Server) blueHunt(ctx context.Context, op, who string, decodeData func(any) error) (any, error) {
	b, err := s.huntBook(ctx, who)
	if err != nil {
		return nil, err
	}
	switch op {
	case OpBlueHuntTemplates:
		return hunt.Templates(), nil
	case OpBlueHuntList:
		var r BlueHuntListRequest
		if err := decodeData(&r); err != nil {
			return nil, err
		}
		list := b.List(r.Org, r.Retired)
		if orgs := s.readableOrgs(who); orgs != nil {
			kept := list[:0]
			for _, e := range list {
				if orgs[e.Org] {
					kept = append(kept, e)
				}
			}
			list = kept
		}
		return list, nil
	case OpBlueHuntSave:
		var h hunt.Hypothesis
		if err := decodeData(&h); err != nil {
			return nil, err
		}
		if err := s.mayRead(ctx, who, h.Org); err != nil {
			return nil, err
		}
		return b.Save(ctx, h, who)
	case OpBlueHuntRetire:
		var r BlueHuntRef
		if err := decodeData(&r); err != nil {
			return nil, err
		}
		if h, ok := b.Get(r.ID); ok {
			if err := s.mayRead(ctx, who, h.Org); err != nil {
				return nil, err
			}
		}
		return b.Retire(ctx, r.ID, who)
	case OpBlueHuntRun:
		var r hunt.RunRequest
		if err := decodeData(&r); err != nil {
			return nil, err
		}
		if h, ok := b.Get(r.ID); ok {
			if err := s.mayRead(ctx, who, h.Org); err != nil {
				return nil, err
			}
		}
		return b.Run(ctx, r, who)
	}
	return nil, errors.New("unknown hunt operation")
}
