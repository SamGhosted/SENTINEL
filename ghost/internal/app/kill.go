// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package app

import (
	"context"
	"fmt"

	"github.com/SamGhosted/SENTINEL/ghost/internal/approval"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// killAuthority is the production approval.KillAuthority. It answers for the
// three scopes and refuses anything else, and anything it cannot establish
// (fail closed). The subject is already normalized by the approval service.
//
//   - mandate: a client-side signatory of that mandate (§7);
//   - organisation: a client-side signatory of at least one mandate of that
//     organisation, so one organisation can never stop another;
//   - instance: only the operators of the GHOST instance named in its
//     configuration; none by default.
type killAuthority struct {
	approvers policy.ApproverDirectory
	mandates  *MandateBook
	admins    map[string]bool
}

func (k killAuthority) MayEngage(ctx context.Context, scope approval.KillScope, id, subject string) (bool, error) {
	switch scope {
	case approval.ScopeMandate:
		return k.isClient(ctx, id, subject)
	case approval.ScopeOrganisation:
		if id == "" || id == policy.GlobalKillSwitch {
			return false, nil
		}
		for _, mandateID := range k.mandates.OrgMandates(id) {
			ok, err := k.isClient(ctx, mandateID, subject)
			if err != nil || ok {
				return ok, err
			}
		}
		return false, nil
	case approval.ScopeInstance:
		return id == policy.GlobalKillSwitch && k.admins[subject], nil
	default:
		return false, fmt.Errorf("app: unknown kill switch scope %q", scope)
	}
}

func (k killAuthority) isClient(ctx context.Context, mandateID, subject string) (bool, error) {
	role, err := k.approvers.Role(ctx, mandateID, subject)
	if err != nil {
		return false, err
	}
	return role == policy.ClientApprover, nil
}
