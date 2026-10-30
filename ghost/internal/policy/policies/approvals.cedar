// Human approval requirements (docs/ghost/ARCHITECTURE.md §4.1, §7).
//
// Evaluated only once Action::"execute" is permitted. A forbid here yields
// NeedsApproval, not Deny. `approvals` counts distinct registered approvers
// whose approval is bound to this request digest, unexpired, unrevoked and
// not given by the requester; `clientApprovals` those of them on the client
// side. As for execute, the permit states the requirement positively.

permit (principal, action == Action::"release", resource)
when {
  context.level <= 2 ||
  (context.level == 3 && context.approvals >= 1) ||
  (context.level == 4 && context.approvals >= 2) ||
  (context.level == 5 && context.approvals >= 2 && context.clientApprovals >= 1)
};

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
