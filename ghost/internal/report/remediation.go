package report

// remediationLibrary maps a finding rule to concrete remediation guidance. It
// is a starting set keyed by the rules the current engines emit; an unknown
// rule falls back to defaultRemediation. The guidance is advisory text for the
// client's report, not an instruction GHOST acts on.
var remediationLibrary = map[string]string{
	"ACTIVE-EXPOSED-RESOURCE": "Restrict the resource: require authentication and authorization, or remove it from the public surface. " +
		"Confirm the exposure is closed with a re-test.",
	"INVESTIGATE-SENSITIVE-CONTENT": "Remove or protect the exposed content, and rotate any secret that was reachable (treat it as compromised). " +
		"Add access controls so the path can no longer be read anonymously.",
	"IDGRAPH-ESCALATION-PATH": "Cut the escalation relation highlighted by the path (remove the membership, role or control that is not needed), " +
		"apply least privilege, and prefer the cuts the analysis ranks as covering the most paths.",
	"DETECTCHECK-COVERAGE-GAP":       "Add or tune a detection rule so the technique's trace raises an alert, then re-run the coverage check to confirm it is now detected.",
	"DETECTCHECK-TECHNIQUE-REPLAYED": "Informational: the technique's trace was emitted as a reference for the detection-coverage comparison. No remediation by itself.",
	"REMEDIATE-CHANGE-APPLIED":       "Informational: a reversible, approved change was applied and held. Keep the recorded rollback plan available.",
	"REMEDIATE-CHANGE-ROLLED-BACK":   "Informational: an approved change did not hold and the declared rollback ran. Investigate why the change was refused or had no effect.",
}

const defaultRemediation = "Review the finding against your configuration, confirm whether it is exploitable in context, " +
	"apply least privilege and defence in depth, and re-test to confirm the fix."

// Remediation returns the guidance for a rule, or a generic default.
func Remediation(rule string) string {
	if r, ok := remediationLibrary[rule]; ok {
		return r
	}
	return defaultRemediation
}
