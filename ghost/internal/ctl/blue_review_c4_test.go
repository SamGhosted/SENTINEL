package ctl

import (
	"testing"
)

// Review (D16): a red execution that started and then failed or was
// interrupted may have sent traffic: it must still be recorded for the
// deconfliction, marked as not completed.
func TestRecordAssessmentOfFailedRun(t *testing.T) {
	r, s := startBlue(t)
	defer r.stop(s)
	req := r.l1Request()
	req.Params["records"] = "x\n"
	if r.ran(s, "alice", req) {
		t.Fatal("the passive engine must refuse these records at execution")
	}
	got := s.assessments.Overlapping("acme", r.clock.Now(), r.clock.Now(), 0)
	if len(got) != 1 || got[0].Completed {
		t.Fatalf("failed run not recorded as an incomplete assessment: %+v", got)
	}
}
