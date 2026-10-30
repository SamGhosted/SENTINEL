// Human approval requirements (docs/ghost/ARCHITECTURE.md §4.1, §7).
//
// Evaluated only once Action::"execute" is permitted. A forbid here yields
// NeedsApproval, not Deny. `approvals` counts distinct, unexpired, unrevoked
// approvers bound to this request digest and different from the requester.

permit (principal, action == Action::"release", resource);

@id("approval_l3")
@reason("L3 needs 1 approval")
forbid (principal, action == Action::"release", resource)
when { context.level == 3 && context.approvals < 1 };

@id("approval_l4")
@reason("L4 needs 2 distinct approvals")
forbid (principal, action == Action::"release", resource)
when { context.level == 4 && context.approvals < 2 };

@id("approval_l5")
@reason("L5 needs 2 distinct approvals")
forbid (principal, action == Action::"release", resource)
when { context.level == 5 && context.approvals < 2 };

@id("approval_l5_client")
@reason("L5 needs at least one client-side approval")
forbid (principal, action == Action::"release", resource)
when { context.level == 5 && context.clientApprovals < 1 };
