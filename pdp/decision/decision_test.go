package decision_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/fastabc/fastiam/pdp/decision"
)

func TestDecisionWireContract(t *testing.T) {
	encoded, err := json.Marshal(decision.CheckOutput{Decision: decision.Allow, DecisionID: "dec_test", EvaluatedRevision: 5})
	if err != nil || string(encoded) != `{"decision":"DECISION_ALLOW","decision_id":"dec_test","evaluated_revision":5}` {
		t.Fatalf("unexpected verdict format: %s (%v)", encoded, err)
	}
	valid := decision.CheckInput{ScopeID: "org_a", Permission: "orders:items.read", AtLeastRevision: 1}
	if !valid.Valid() {
		t.Fatal("valid scope-only check rejected")
	}
	invalid := valid
	invalid.ResourceID = "item_a"
	if invalid.Valid() {
		t.Fatal("accepted a virtual resource without its type")
	}
	invalid.ResourceType, invalid.AtLeastRevision = "order", -1
	if invalid.Valid() || decision.MaxBatchItems != 200 || decision.MaxMessageBytes != 256<<10 {
		t.Fatal("decision bounds drifted")
	}
}

func TestBearerWireContract(t *testing.T) {
	if got, err := decision.Bearer([]string{" bearer test.subject "}); err != nil || got != "test.subject" {
		t.Fatal("valid Bearer transport credential rejected")
	}
	for _, headers := range [][]string{nil, {"Basic credential"}, {"Bearer a", "Bearer b"},
		{"Bearer a,b"}, {"Bearer " + strings.Repeat("x", decision.MaxTokenBytes+1)}} {
		if _, err := decision.Bearer(headers); !errors.Is(err, decision.ErrUnauthorized) {
			t.Fatal("invalid credential syntax was not rejected")
		}
	}
}
