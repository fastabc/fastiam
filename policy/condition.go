package policy

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastkit/ruleset"
)

const (
	maxConditionBytes  = 64 << 10
	maxConditionDepth  = 16
	maxConditionNodes  = 128
	maxConditionValues = 64
)

// Condition is a structured, depth-bounded ABAC AST node evaluated safely without arbitrary script execution.
// A node is either a logical combinator (And/Or/Not) or a leaf comparison (Field + Op + Value/ValueRef/Values).
type Condition struct {
	And      []Condition `json:"and,omitempty"`
	Or       []Condition `json:"or,omitempty"`
	Not      *Condition  `json:"not,omitempty"`
	Field    string      `json:"field,omitempty"`     // e.g. "env.ip", "resource.owner_id", "subject.tier", "scope.env"
	Op       string      `json:"op,omitempty"`        // eq | neq | in | not_in | prefix | exists | cidr | time_between | gte | lte
	Value    string      `json:"value,omitempty"`     // scalar operand or "$subject.id" variable reference
	ValueRef string      `json:"value_ref,omitempty"` // explicit dotted attribute reference e.g. "subject.tier"
	Values   []string    `json:"values,omitempty"`    // list operand for in / not_in / cidr / time_between

	compiledIPSet *ruleset.IPSet
}

// EvalContext supplies attribute namespaces for ABAC condition evaluation.
type EvalContext struct {
	Subject  map[string]string
	Resource map[string]string
	Scope    map[string]string
	Env      map[string]string
	Now      time.Time

	account   *domainid.Account
	scopeNode *authz.ScopeNode
	resource  *authz.ResourceRef
}

// Lookup resolves a dotted attribute path across subject.*, resource.*, scope.*, and env.*.
func (ctx EvalContext) Lookup(path string) (string, bool) {
	ns, key, ok := strings.Cut(path, ".")
	if !ok || key == "" {
		return "", false
	}
	switch ns {
	case "subject":
		if ctx.account != nil {
			switch key {
			case "id":
				return ctx.account.ID, true
			case "realm_id":
				return ctx.account.RealmID, true
			case "kind":
				return string(ctx.account.Kind), true
			case "email":
				return ctx.account.Email, true
			case "username":
				return ctx.account.Username, true
			}
			v, exists := ctx.account.Attributes[key]
			return v, exists
		}
		v, exists := ctx.Subject[key]
		return v, exists
	case "resource":
		if ctx.resource != nil {
			switch key {
			case "type":
				return ctx.resource.Type, true
			case "id":
				return ctx.resource.ID, true
			case "owner_id":
				if ctx.resource.OwnerID == "" {
					return "", false
				}
				return ctx.resource.OwnerID, true
			}
			v, exists := ctx.resource.Attributes[key]
			return v, exists
		}
		v, exists := ctx.Resource[key]
		return v, exists
	case "scope":
		if ctx.scopeNode != nil {
			switch key {
			case "id":
				return ctx.scopeNode.ID, true
			case "kind":
				return string(ctx.scopeNode.Kind), true
			case "slug":
				return ctx.scopeNode.Slug, true
			case "path":
				return ctx.scopeNode.Path, true
			case "owner_id":
				return ctx.scopeNode.OwnerID, true
			}
			v, exists := ctx.scopeNode.Attributes[key]
			return v, exists
		}
		v, exists := ctx.Scope[key]
		return v, exists
	case "env":
		v, exists := ctx.Env[key]
		return v, exists
	default:
		return "", false
	}
}

// ParseCondition parses and strictly validates a JSON ABAC condition.
// Empty/null/{} root returns (nil, nil) representing an unconditional policy.
// Malformed JSON, unknown fields, duplicate keys, excessive nesting (>16), or trailing data are rejected.
func ParseCondition(raw string) (*Condition, error) {
	if len(raw) > maxConditionBytes {
		return nil, fmt.Errorf("policy: condition size exceeds %d bytes", maxConditionBytes)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return nil, nil
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	nodes := 0
	c, err := readCondition(dec, 0, &nodes)
	if err != nil {
		return nil, fmt.Errorf("policy: invalid condition: %w", err)
	}
	if strings.TrimSpace(trimmed[dec.InputOffset():]) != "" {
		return nil, fmt.Errorf("policy: trailing condition data")
	}
	return c, nil
}

func readCondition(dec *json.Decoder, depth int, nodes *int) (*Condition, error) {
	*nodes++
	if *nodes > maxConditionNodes {
		return nil, fmt.Errorf("node count exceeds %d", maxConditionNodes)
	}
	if depth > maxConditionDepth {
		return nil, fmt.Errorf("depth exceeds %d", maxConditionDepth)
	}
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return nil, fmt.Errorf("expected a condition object")
	}
	c := new(Condition)
	seen := map[string]bool{}
	for dec.More() {
		token, err := dec.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return nil, fmt.Errorf("invalid or duplicate condition field %q", key)
		}
		seen[key] = true
		switch key {
		case "and", "or":
			if token, err := dec.Token(); err != nil || token != json.Delim('[') {
				return nil, fmt.Errorf("expected %s array", key)
			}
			var children []Condition
			for dec.More() {
				child, err := readCondition(dec, depth+1, nodes)
				if err != nil {
					return nil, err
				}
				children = append(children, *child)
			}
			if token, err := dec.Token(); err != nil || token != json.Delim(']') || len(children) == 0 {
				return nil, fmt.Errorf("expected a nonempty %s array", key)
			}
			if key == "and" {
				c.And = children
			} else {
				c.Or = children
			}
		case "not":
			c.Not, err = readCondition(dec, depth+1, nodes)
			if err != nil {
				return nil, err
			}
		case "values":
			tok, err := dec.Token()
			if err != nil || tok != json.Delim('[') {
				return nil, fmt.Errorf("expected values array")
			}
			var vals []string
			for dec.More() {
				elem, err := dec.Token()
				s, ok := elem.(string)
				if err != nil || !ok {
					return nil, fmt.Errorf("values elements must be strings")
				}
				if len(vals) >= maxConditionValues {
					return nil, fmt.Errorf("values length exceeds %d", maxConditionValues)
				}
				vals = append(vals, s)
			}
			if tok, err := dec.Token(); err != nil || tok != json.Delim(']') || len(vals) == 0 {
				return nil, fmt.Errorf("expected nonempty values")
			}
			c.Values = vals
		case "field", "op", "value", "value_ref":
			token, err := dec.Token()
			value, ok := token.(string)
			if err != nil || !ok {
				return nil, fmt.Errorf("%s must be a string", key)
			}
			switch key {
			case "field":
				c.Field = value
			case "op":
				c.Op = value
			case "value":
				c.Value = value
			case "value_ref":
				c.ValueRef = value
			}
		default:
			return nil, fmt.Errorf("unknown condition field %q", key)
		}
	}
	if token, err := dec.Token(); err != nil || token != json.Delim('}') {
		return nil, fmt.Errorf("expected end of condition")
	}
	if seen["and"] || seen["or"] || seen["not"] {
		if len(seen) != 1 {
			return nil, fmt.Errorf("a combinator must be the only field")
		}
		return c, nil
	}
	if err := c.validateLeaf(seen["value"], seen["value_ref"]); err != nil {
		return nil, err
	}
	return c, nil
}

func isValidAttrPath(path string) bool {
	ns, name, ok := strings.Cut(path, ".")
	if !ok || name == "" {
		return false
	}
	switch ns {
	case "subject", "resource", "scope", "env":
		return true
	default:
		return false
	}
}

func (c *Condition) validateLeaf(hasValue, hasValueRef bool) error {
	op := strings.ToLower(strings.TrimSpace(c.Op))
	if len(c.Values) > maxConditionValues {
		return fmt.Errorf("values length exceeds %d", maxConditionValues)
	}
	if hasValue && hasValueRef {
		return fmt.Errorf("cannot set both value and value_ref")
	}
	if hasValueRef && !isValidAttrPath(c.ValueRef) {
		return fmt.Errorf("invalid value_ref path %q", c.ValueRef)
	}
	if op == "time_between" {
		if c.Field != "" && !isValidAttrPath(c.Field) {
			return fmt.Errorf("invalid condition field path %q", c.Field)
		}
		if hasValue || hasValueRef || len(c.Values) != 2 {
			return fmt.Errorf("time_between requires two HH:MM bounds")
		}
		for _, bound := range c.Values {
			if _, err := time.Parse("15:04", bound); err != nil || len(bound) != 5 {
				return fmt.Errorf("invalid HH:MM bound %q", bound)
			}
		}
		return nil
	}
	if !isValidAttrPath(c.Field) {
		return fmt.Errorf("invalid condition field path %q", c.Field)
	}
	hasScalar := hasValue || hasValueRef
	switch op {
	case "exists":
		if hasScalar || c.Values != nil {
			return fmt.Errorf("exists does not accept value/value_ref/values")
		}
	case "eq", "neq", "prefix", "gte", "lte":
		if !hasScalar || c.Values != nil {
			return fmt.Errorf("%s requires a scalar value or value_ref", op)
		}
		if hasValue && strings.HasPrefix(c.Value, "$") {
			if !isValidAttrPath(strings.TrimPrefix(c.Value, "$")) {
				return fmt.Errorf("invalid variable reference %q", c.Value)
			}
		} else if hasValue && (op == "gte" || op == "lte") {
			v, err := strconv.ParseFloat(c.Value, 64)
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
				return fmt.Errorf("%s requires a finite numeric value, got %q", op, c.Value)
			}
		}
	case "in", "not_in":
		if hasScalar || len(c.Values) == 0 {
			return fmt.Errorf("%s requires a list of values", op)
		}
		for _, v := range c.Values {
			if strings.HasPrefix(v, "$") && !isValidAttrPath(strings.TrimPrefix(v, "$")) {
				return fmt.Errorf("invalid variable reference %q", v)
			}
		}
	case "cidr":
		if hasScalar == (c.Values != nil) {
			return fmt.Errorf("cidr requires either value/value_ref or values")
		}
		if hasValueRef {
			return nil
		}
		networks := c.Values
		if hasValue {
			if strings.HasPrefix(c.Value, "$") {
				if !isValidAttrPath(strings.TrimPrefix(c.Value, "$")) {
					return fmt.Errorf("invalid cidr reference %q", c.Value)
				}
				return nil
			}
			networks = []string{c.Value}
		}
		compiled := make([]netip.Prefix, 0, len(networks))
		for _, network := range networks {
			prefix, err := netip.ParsePrefix(network)
			if err != nil || prefix.Addr().Zone() != "" {
				return fmt.Errorf("invalid CIDR %q", network)
			}
			compiled = append(compiled, prefix)
		}
		c.compiledIPSet = ruleset.CompileIPSet(compiled)
	default:
		return fmt.Errorf("unknown condition operator %q", c.Op)
	}
	return nil
}

// Evaluate evaluates the Condition AST against ctx and returns (matched, reason).
func (c *Condition) Evaluate(ctx EvalContext) (bool, string) {
	if c == nil {
		return true, "no condition"
	}
	if len(c.And) > 0 {
		for _, sub := range c.And {
			ok, why := sub.Evaluate(ctx)
			if !ok {
				return false, fmt.Sprintf("AND failed: %s", why)
			}
		}
		return true, "all AND clauses matched"
	}
	if len(c.Or) > 0 {
		var reasons []string
		for _, sub := range c.Or {
			ok, why := sub.Evaluate(ctx)
			if ok {
				return true, fmt.Sprintf("OR matched: %s", why)
			}
			reasons = append(reasons, why)
		}
		return false, fmt.Sprintf("OR failed (%s)", strings.Join(reasons, "; "))
	}
	if c.Not != nil {
		ok, why := c.Not.Evaluate(ctx)
		if ok {
			return false, fmt.Sprintf("NOT negated match (%s)", why)
		}
		return true, "NOT matched"
	}
	if c.Field == "" && c.Op == "" {
		return false, "empty condition"
	}

	op := strings.ToLower(strings.TrimSpace(c.Op))
	if op == "time_between" {
		if len(c.Values) != 2 {
			return false, "time_between requires 2 HH:MM bounds"
		}
		now := ctx.Now
		if now.IsZero() {
			now = time.Now().UTC()
		} else {
			now = now.UTC()
		}
		cur := now.Format("15:04")
		start, end := c.Values[0], c.Values[1]
		ok := cur >= start && cur <= end
		if start > end {
			ok = cur >= start || cur <= end
		}
		return ok, fmt.Sprintf("time %s between %s and %s -> %v", cur, start, end, ok)
	}

	lhs, lhsOK := ctx.Lookup(c.Field)
	rhs, rhsOK, isRef := resolveScalarOperand(c.Value, c.ValueRef, ctx)

	switch op {
	case "exists":
		ok := lhsOK && lhs != ""
		return ok, fmt.Sprintf("%s exists -> %v", c.Field, ok)
	case "eq":
		ok := lhsOK && (!isRef || rhsOK) && lhs == rhs
		if isRef {
			return ok, fmt.Sprintf("%s (%q) == ref(%q) -> %v", c.Field, lhs, rhs, ok)
		}
		return ok, fmt.Sprintf("%s (%q) == %q -> %v", c.Field, lhs, rhs, ok)
	case "neq":
		// Fail closed when either the left attribute or a referenced right operand is absent.
		ok := lhsOK && (!isRef || rhsOK) && lhs != rhs
		if isRef {
			return ok, fmt.Sprintf("%s (%q) != ref(%q) -> %v", c.Field, lhs, rhs, ok)
		}
		return ok, fmt.Sprintf("%s (%q) != %q -> %v", c.Field, lhs, rhs, ok)
	case "prefix":
		ok := lhsOK && (!isRef || rhsOK) && strings.HasPrefix(lhs, rhs)
		return ok, fmt.Sprintf("%s (%q) has prefix %q -> %v", c.Field, lhs, rhs, ok)
	case "in":
		if !lhsOK {
			return false, fmt.Sprintf("%s missing for in %v", c.Field, c.Values)
		}
		for _, raw := range c.Values {
			cand, candOK, candRef := resolveScalarOperand(raw, "", ctx)
			if candRef && !candOK {
				continue
			}
			if lhs == cand {
				return true, fmt.Sprintf("%s (%q) in %v -> true", c.Field, lhs, c.Values)
			}
		}
		return false, fmt.Sprintf("%s (%q) not in %v", c.Field, lhs, c.Values)
	case "not_in":
		if !lhsOK {
			return false, fmt.Sprintf("%s missing for not_in %v -> false", c.Field, c.Values)
		}
		for _, raw := range c.Values {
			cand, candOK, candRef := resolveScalarOperand(raw, "", ctx)
			if candRef && !candOK {
				return false, fmt.Sprintf("%s excluded ref %q missing -> false", c.Field, raw)
			}
			if lhs == cand {
				return false, fmt.Sprintf("%s (%q) in excluded %v", c.Field, lhs, c.Values)
			}
		}
		return true, fmt.Sprintf("%s (%q) not_in %v -> true", c.Field, lhs, c.Values)
	case "cidr":
		if !lhsOK {
			return false, fmt.Sprintf("%s missing for cidr", c.Field)
		}
		addr, err1 := netip.ParseAddr(lhs)
		if err1 != nil || addr.Zone() != "" {
			return false, fmt.Sprintf("%s (%q) is not a valid IP", c.Field, lhs)
		}
		if c.compiledIPSet != nil {
			if c.compiledIPSet.Contains(addr) {
				return true, fmt.Sprintf("%s (%s) matched CIDR set", c.Field, lhs)
			}
			return false, fmt.Sprintf("%s (%s) outside CIDR set", c.Field, lhs)
		}
		candidates := c.Values
		if len(candidates) == 0 && rhsOK && rhs != "" {
			candidates = []string{rhs}
		}
		var prefixes []netip.Prefix
		for _, p := range candidates {
			if prefix, err2 := netip.ParsePrefix(p); err2 == nil && prefix.Addr().Zone() == "" {
				prefixes = append(prefixes, prefix)
			}
		}
		if len(prefixes) > 0 && ruleset.CompileIPSet(prefixes).Contains(addr) {
			return true, fmt.Sprintf("%s (%s) matched CIDR %v", c.Field, lhs, candidates)
		}
		return false, fmt.Sprintf("%s (%s) outside CIDR %v", c.Field, lhs, candidates)
	case "gte", "lte":
		if !lhsOK || (isRef && !rhsOK) {
			return false, fmt.Sprintf("missing operand for %s %s", c.Field, op)
		}
		lf, err1 := strconv.ParseFloat(lhs, 64)
		rf, err2 := strconv.ParseFloat(rhs, 64)
		if err1 != nil || err2 != nil || math.IsNaN(lf) || math.IsInf(lf, 0) || math.IsNaN(rf) || math.IsInf(rf, 0) {
			return false, fmt.Sprintf("numeric parse failed for %s (%q) %s %q", c.Field, lhs, op, rhs)
		}
		var ok bool
		if op == "gte" {
			ok = lf >= rf
		} else {
			ok = lf <= rf
		}
		return ok, fmt.Sprintf("%s (%v) %s %v -> %v", c.Field, lf, op, rf, ok)
	default:
		return false, fmt.Sprintf("unsupported op %q", c.Op)
	}
}

// matches evaluates the Condition AST without allocating trace/reason strings.
// Semantics must stay identical to Evaluate.
func (c *Condition) matches(ctx EvalContext) bool {
	if c == nil {
		return true
	}
	if len(c.And) > 0 {
		for i := range c.And {
			if !c.And[i].matches(ctx) {
				return false
			}
		}
		return true
	}
	if len(c.Or) > 0 {
		for i := range c.Or {
			if c.Or[i].matches(ctx) {
				return true
			}
		}
		return false
	}
	if c.Not != nil {
		return !c.Not.matches(ctx)
	}
	if c.Field == "" && c.Op == "" {
		return false
	}

	op := strings.ToLower(strings.TrimSpace(c.Op))
	if op == "time_between" {
		if len(c.Values) != 2 {
			return false
		}
		now := ctx.Now
		if now.IsZero() {
			now = time.Now().UTC()
		} else {
			now = now.UTC()
		}
		cur := now.Format("15:04")
		start, end := c.Values[0], c.Values[1]
		if start > end {
			return cur >= start || cur <= end
		}
		return cur >= start && cur <= end
	}

	lhs, lhsOK := ctx.Lookup(c.Field)
	rhs, rhsOK, isRef := resolveScalarOperand(c.Value, c.ValueRef, ctx)

	switch op {
	case "exists":
		return lhsOK && lhs != ""
	case "eq":
		return lhsOK && (!isRef || rhsOK) && lhs == rhs
	case "neq":
		return lhsOK && (!isRef || rhsOK) && lhs != rhs
	case "prefix":
		return lhsOK && (!isRef || rhsOK) && strings.HasPrefix(lhs, rhs)
	case "in":
		if !lhsOK {
			return false
		}
		for _, raw := range c.Values {
			cand, candOK, candRef := resolveScalarOperand(raw, "", ctx)
			if candRef && !candOK {
				continue
			}
			if lhs == cand {
				return true
			}
		}
		return false
	case "not_in":
		if !lhsOK {
			return false
		}
		for _, raw := range c.Values {
			cand, candOK, candRef := resolveScalarOperand(raw, "", ctx)
			if candRef && !candOK {
				return false
			}
			if lhs == cand {
				return false
			}
		}
		return true
	case "cidr":
		if !lhsOK {
			return false
		}
		addr, err1 := netip.ParseAddr(lhs)
		if err1 != nil || addr.Zone() != "" {
			return false
		}
		if c.compiledIPSet != nil {
			return c.compiledIPSet.Contains(addr)
		}
		candidates := c.Values
		if len(candidates) == 0 && rhsOK && rhs != "" {
			candidates = []string{rhs}
		}
		var prefixes []netip.Prefix
		for _, p := range candidates {
			if prefix, err2 := netip.ParsePrefix(p); err2 == nil && prefix.Addr().Zone() == "" {
				prefixes = append(prefixes, prefix)
			}
		}
		return len(prefixes) > 0 && ruleset.CompileIPSet(prefixes).Contains(addr)
	case "gte", "lte":
		if !lhsOK || (isRef && !rhsOK) {
			return false
		}
		lf, err1 := strconv.ParseFloat(lhs, 64)
		rf, err2 := strconv.ParseFloat(rhs, 64)
		if err1 != nil || err2 != nil || math.IsNaN(lf) || math.IsInf(lf, 0) || math.IsNaN(rf) || math.IsInf(rf, 0) {
			return false
		}
		if op == "gte" {
			return lf >= rf
		}
		return lf <= rf
	default:
		return false
	}
}

func resolveScalarOperand(val, valRef string, ctx EvalContext) (resolved string, ok bool, isRef bool) {
	if valRef != "" {
		v, found := ctx.Lookup(valRef)
		return v, found, true
	}
	if strings.HasPrefix(val, "$") {
		v, found := ctx.Lookup(strings.TrimPrefix(val, "$"))
		return v, found, true
	}
	return val, true, false
}
