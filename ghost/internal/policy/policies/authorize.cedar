// GHOST authorization rules (docs/ghost/ARCHITECTURE.md §4, §8, §12).
//
// Action::"execute" is deny-by-default plus one forbid per rule. Go gathers
// the facts and passes them as context attributes; these rules decide.
// Rules are listed in the evaluation order of §4.2 and are reported in that
// order (by file position). Every attribute is always provided: an evaluation
// error is treated as a refusal by the engine (fail closed).

permit (principal, action == Action::"execute", resource);

@id("request_invalid")
@reason("request is malformed: unknown level or no target")
forbid (principal, action == Action::"execute", resource)
when { !context.requestValid };

@id("kill_switch")
@reason("kill switch engaged for the organisation")
forbid (principal, action == Action::"execute", resource)
when { context.killSwitchEngaged };

@id("mandate_suspended")
@reason("mandate is suspended")
forbid (principal, action == Action::"execute", resource)
when { context.mandateSuspended };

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
@reason("technique is not declared in the engine catalogue")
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

@id("fragile_technique_unsafe")
@reason("technique is not declared safe for fragile assets")
forbid (principal, action == Action::"execute", resource)
when { context.fragileTargets > 0 && !context.techniqueFragileSafe };

@id("rate_budget")
@reason("no rate budget in the mandate, or requested rate exceeds it")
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
