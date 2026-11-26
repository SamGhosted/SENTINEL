// GHOST authorization rules (docs/ghost/ARCHITECTURE.md §4, §8, §12).
//
// Action::"execute" is deny by default. The single permit lists every
// condition positively, and one forbid per rule restates it negatively to
// name the refusal: a rule forgotten in one form is still enforced by the
// other, and nothing is permitted merely because no forbid matched.
// Go gathers the facts and passes them as context attributes; these rules
// decide. Forbid rules are listed in the evaluation order of §4.2 and are
// reported in that order (by file position). Every attribute is always
// provided: an evaluation error is treated as a refusal by the engine (fail
// closed).

permit (principal, action == Action::"execute", resource)
when {
  !context.killSwitchEngaged &&
  !context.mandateSuspended &&
  context.requestValid &&
  context.mandateValid &&
  context.operatorAuthorised &&
  context.excludedTargets == 0 &&
  context.outOfScopeTargets == 0 &&
  (context.level < 2 || context.targetsWithoutProof == 0) &&
  context.level <= context.mandateMaxLevel &&
  context.mandateActive &&
  !context.techniqueForbidden &&
  context.techniqueKnown &&
  context.level >= context.techniqueMinLevel &&
  (context.fragileTargets == 0 ||
    ((context.level <= 1 || (context.fragileAllowed && context.fragileUncovered == 0)) &&
      context.techniqueFragileSafe)) &&
  context.rateBudget > 0 &&
  !context.rateInvalid &&
  context.requestedRate <= context.rateBudget &&
  (context.level < 3 || (context.contactSet && context.deconflicted &&
    context.campaignFramed && context.techniqueAnnounced && context.campaignWindowOpen)) &&
  (context.level < 5 || context.rollbackPlanSet)
};

@id("kill_switch")
@reason("kill switch engaged for the organisation or the whole instance")
forbid (principal, action == Action::"execute", resource)
when { context.killSwitchEngaged };

@id("mandate_suspended")
@reason("mandate is suspended")
forbid (principal, action == Action::"execute", resource)
when { context.mandateSuspended };

@id("request_invalid")
@reason("request is malformed: unknown level, no target, invalid or duplicate target, invalid identity or encoding")
forbid (principal, action == Action::"execute", resource)
when { !context.requestValid };

@id("mandate_invalid")
@reason("mandate record is invalid: bad level, window or exclusion")
forbid (principal, action == Action::"execute", resource)
when { !context.mandateValid };

@id("operator_not_authorised")
@reason("requester is not an authorised operator for this mandate")
forbid (principal, action == Action::"execute", resource)
when { !context.operatorAuthorised };

@id("target_excluded")
@reason("a target is explicitly excluded by the mandate")
forbid (principal, action == Action::"execute", resource)
when { context.excludedTargets > 0 };

@id("target_out_of_scope")
@reason("a target is outside the mandate scope")
forbid (principal, action == Action::"execute", resource)
when { context.outOfScopeTargets > 0 };

@id("ownership_proof_missing")
@reason("a target has no valid ownership proof (required from L2)")
forbid (principal, action == Action::"execute", resource)
when { context.level >= 2 && context.targetsWithoutProof > 0 };

@id("level_exceeds_mandate")
@reason("requested level exceeds the mandate maximum level")
forbid (principal, action == Action::"execute", resource)
when { context.level > context.mandateMaxLevel };

@id("mandate_inactive")
@reason("mandate is not active at decision time")
forbid (principal, action == Action::"execute", resource)
when { !context.mandateActive };

@id("technique_forbidden")
@reason("technique is forbidden by the rules of engagement")
forbid (principal, action == Action::"execute", resource)
when { context.techniqueForbidden };

@id("technique_unknown")
@reason("technique is not declared in the engine catalogue, or declared without a valid level")
forbid (principal, action == Action::"execute", resource)
when { !context.techniqueKnown };

@id("technique_underdeclared")
@reason("requested level is below the level the technique requires")
forbid (principal, action == Action::"execute", resource)
when { context.techniqueKnown && context.level < context.techniqueMinLevel };

@id("fragile_level_cap")
@reason("fragile asset is limited to L1 unless the mandate lifts it")
forbid (principal, action == Action::"execute", resource)
when { context.fragileTargets > 0 && context.level > 1 && !context.fragileAllowed };

@id("fragile_window_missing")
@reason("fragile asset above L1 needs an open maintenance window with its responsible person present")
forbid (principal, action == Action::"execute", resource)
when { context.fragileTargets > 0 && context.level > 1 && context.fragileAllowed && context.fragileUncovered > 0 };

@id("fragile_technique_unsafe")
@reason("technique is not declared safe for fragile assets")
forbid (principal, action == Action::"execute", resource)
when { context.fragileTargets > 0 && !context.techniqueFragileSafe };

@id("rate_budget")
@reason("no rate budget in the mandate, or requested rate invalid or above it")
forbid (principal, action == Action::"execute", resource)
when { context.rateBudget <= 0 || context.rateInvalid || context.requestedRate > context.rateBudget };

@id("l3_contact_missing")
@reason("L3 requires an emergency contact in the rules of engagement")
forbid (principal, action == Action::"execute", resource)
when { context.level >= 3 && !context.contactSet };

@id("l3_deconfliction_missing")
@reason("L3 campaign start requires a recorded SOC (or client officer, if blind) notification")
forbid (principal, action == Action::"execute", resource)
when { context.level >= 3 && !context.deconflicted };

@id("l3_campaign_unframed")
@reason("L3 requires a campaign announced with its techniques and dates (none recorded for this campaign)")
forbid (principal, action == Action::"execute", resource)
when { context.level >= 3 && !context.campaignFramed };

@id("l3_technique_not_announced")
@reason("technique was not among those announced for this campaign")
forbid (principal, action == Action::"execute", resource)
when { context.level >= 3 && context.campaignFramed && !context.techniqueAnnounced };

@id("l3_outside_campaign_window")
@reason("request is outside the dates announced for this campaign")
forbid (principal, action == Action::"execute", resource)
when { context.level >= 3 && context.campaignFramed && !context.campaignWindowOpen };

@id("l5_rollback_missing")
@reason("L5 requires a rollback plan (rollback_plan parameter)")
forbid (principal, action == Action::"execute", resource)
when { context.level >= 5 && !context.rollbackPlanSet };

@id("l5_production_target")
@reason("L5 active validation is allowed only on assets declared preproduction (decision D57)")
forbid (principal, action == Action::"execute", resource)
when { context.level >= 5 && context.activeValidation && context.nonPreprodTargets > 0 };
