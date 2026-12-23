package policy

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestConditionEvaluationNestingBoundsAndCompiledCIDR(t *testing.T) {
	// Overnight time_between + IPv4-mapped CIDR.
	c, err := ParseCondition(`{"and":[{"field":"env.ip","op":"cidr","values":["10.0.0.0/8","2001:db8::/32"]},{"op":"time_between","values":["22:00","06:00"]}]}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		ip, at string
		want   bool
	}{
		{"::ffff:10.3.2.1", "22:00", true}, {"10.3.2.1", "23:59", true}, {"10.3.2.1", "00:00", true},
		{"2001:db8::1", "06:00", true}, {"::ffff:10.3.2.1", "06:01", false}, {"10.3.2.1", "21:59", false}, {"192.0.2.1", "00:00", false},
	} {
		now, _ := time.Parse("15:04", tt.at)
		if ok, why := c.Evaluate(EvalContext{Now: now, Env: map[string]string{"ip": tt.ip}}); ok != tt.want {
			t.Errorf("%s at %s: want %t, got %s", tt.ip, tt.at, tt.want, why)
		}
	}

	// Nesting depth bound.
	branch := `{"field":"subject.id","op":"eq","value":"user"}`
	for range maxConditionDepth {
		branch = `{"not":` + branch + `}`
	}
	if _, err := ParseCondition(branch); err != nil {
		t.Fatalf("allowed depth: %v", err)
	}
	if _, err := ParseCondition(`{"or":[` + branch + `]}`); err == nil {
		t.Fatal("accepted depth beyond limit")
	}

	// Malformed expressions rejected; empty policies return nil.
	for _, raw := range []string{
		`{"field":"subject.id","op":"unsupported","value":"user"}`, `{"field":"subject.id","op":"eq"}`,
		`{"field":"subject.id","op":"eq","value":"a","value_ref":"subject.id"}`, `{"field":"subject.id","op":"eq","value_ref":"invalid_ns"}`,
		`{"field":"subject.id","op":"exists","value":"true"}`, `{"field":"subject.id","op":"not_in","values":[]}`,
		`{"field":"subject.id","op":"eq","value":"user","op":"neq"}`, `{"field":"env.ip","op":"cidr","value":"invalid"}`,
		`{"op":"time_between","values":["24:00","06:00"]}`, `{"op":"time_between","values":["9:00","18:00"]}`,
		`{"and":[]}`, `{"or":[{}]}`, `{"not":null}`, `{"unknown":true}`,
		`{"not":{"field":"subject.id","op":"eq","value":"user"},"op":"eq"}`, `{"field":"subject.id","op":"eq","value":"user"} {}`,
		`{"field":"bogus.key","op":"eq","value":"x"}`,
	} {
		if _, err := ParseCondition(raw); err == nil {
			t.Errorf("accepted invalid condition: %s", raw)
		}
	}
	for _, raw := range []string{"", "{}", "null"} {
		if c, err := ParseCondition(raw); c != nil || err != nil {
			t.Errorf("empty condition %q: %+v %v", raw, c, err)
		}
	}

	ctx := EvalContext{
		Subject:  map[string]string{"id": "acc_1", "tier": "gold", "level": "5"},
		Resource: map[string]string{"owner_id": "acc_1", "tier": "gold", "amount": "120.5"},
		Scope:    map[string]string{"env": "prod", "region": "us-east"},
		Env:      map[string]string{"ip": "10.1.2.3"},
		Now:      time.Date(2026, 12, 13, 14, 0, 0, 0, time.UTC),
	}
	if ok, err := evaluateTestCondition(`{"and":[
		{"field":"resource.owner_id","op":"eq","value":"$subject.id"},
		{"field":"resource.tier","op":"eq","value_ref":"subject.tier"},
		{"field":"scope.env","op":"eq","value":"prod"},
		{"field":"scope.region","op":"prefix","value":"us-"},
		{"field":"subject.tier","op":"exists"},
		{"field":"resource.amount","op":"gte","value":"100"},
		{"field":"subject.level","op":"lte","value":"10"},
		{"field":"env.hour","op":"time_between","values":["09:00","18:00"]}
	]}`, ctx); err != nil || !ok {
		t.Fatalf("complex condition: ok=%v err=%v", ok, err)
	}
	if ok, err := evaluateTestCondition(`{"field":"resource.missing_a","op":"eq","value_ref":"subject.missing_b"}`, ctx); err != nil || ok {
		t.Fatalf("missing attribute ref eq should be false: ok=%v err=%v", ok, err)
	}

	// Node/value bounds & precompiled CIDR prefixes.
	leaves := make([]string, maxConditionNodes-1)
	for i := range leaves {
		leaves[i] = `{"field":"subject.id","op":"eq","value":"u"}`
	}
	if _, err := ParseCondition(`{"and":[` + strings.Join(leaves, ",") + `]}`); err != nil {
		t.Fatalf("max nodes rejected: %v", err)
	}
	if _, err := ParseCondition(`{"and":[` + strings.Join(append(leaves, leaves[0]), ",") + `]}`); err == nil {
		t.Fatal("over-max nodes accepted")
	}
	vals := make([]string, maxConditionValues)
	for i := range vals {
		vals[i] = `"v"`
	}
	if _, err := ParseCondition(`{"field":"subject.tier","op":"in","values":[` + strings.Join(vals, ",") + `]}`); err != nil {
		t.Fatalf("max values rejected: %v", err)
	}
	if _, err := ParseCondition(`{"field":"subject.tier","op":"in","values":[` + strings.Join(append(vals, `"v"`), ",") + `]}`); err == nil {
		t.Fatal("over-max values accepted")
	}
	c2, err := ParseCondition(`{"field":"env.ip","op":"cidr","values":["10.0.0.0/8","2001:db8::/32"]}`)
	if err != nil || len(c2.compiledPrefixes) != 2 {
		t.Fatalf("precompiled CIDR: %+v err=%v", c2, err)
	}
	c2.Values = []string{"not-a-cidr"}
	if ok, why := c2.Evaluate(EvalContext{Env: map[string]string{"ip": "10.1.2.3"}}); !ok {
		t.Fatalf("precompiled CIDR ignored: %s", why)
	}
}

func TestGroupAncestorsRequireExistingGroupInSameRealm(t *testing.T) {
	s := policySnapshot{
		groupParents:  map[string]map[string]string{"app": {"child": "parent", "parent": "missing"}, "other": {"missing": ""}},
		accountGroups: map[string]map[string][]string{"app": {"member": {"child"}}},
	}
	if got := s.expandAccountGroups("app", "member"); !slices.Equal(got, []string{"child", "parent"}) {
		t.Fatalf("group ancestry: %v", got)
	}
}

// evaluateTestCondition parses test fixtures through the production compiler, then
// evaluates the resulting expression.
func evaluateTestCondition(raw string, ctx EvalContext) (bool, error) {
	cond, err := ParseCondition(raw)
	if err != nil {
		return false, err
	}
	ok, _ := cond.Evaluate(ctx)
	return ok, nil
}
