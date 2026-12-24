package policy

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain/authz"
)

func TestCheckManyUsesTheSameUTCDefaultClockAsCheck(t *testing.T) {
	utc := time.Now().UTC()
	st := newFixedPolicyTx(1, true)
	st.roles[0].ConditionJSON = fmt.Sprintf(`{"op":"time_between","values":[%q,%q]}`,
		utc.Add(-15*time.Minute).Format("15:04"), utc.Add(15*time.Minute).Format("15:04"))
	e := NewEngine(st, nil)
	req := strictPolicyReq()
	explicit, sameInstantOtherZone, outside := req, req, req
	explicit.Now = utc
	sameInstantOtherZone.Now = utc.In(time.FixedZone("other-business-zone", 8*60*60))
	outside.Now = utc.Add(8 * time.Hour)

	if allow, err := e.Check(t.Context(), req); err != nil || !allow {
		t.Fatalf("single UTC check: allow=%v err=%v", allow, err)
	}
	got, err := e.CheckMany(t.Context(), []authz.PolicyRequest{req, explicit, sameInstantOtherZone, outside})
	if err != nil || !slices.Equal(got, []bool{true, true, true, false}) {
		t.Fatalf("default or explicit policy time changed in batch: %v err=%v", got, err)
	}
}
