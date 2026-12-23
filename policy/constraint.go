package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
)

// ResourceGrantRule is a validated, immutable resource grant restriction.
// Covers also checks delegation coverage during anti-escalation validation.
type ResourceGrantRule interface {
	ResourceType() string
	Covers(target any) bool
}

// ResourceConstraint parses and interprets host-defined JSON constraints
// on ResourceGrant records (for example namespace/key scoping).
type ResourceConstraint interface {
	ResourceType() string
	ParseGrant(raw json.RawMessage, actions []string) (ResourceGrantRule, error)
	Discoverable(action string) bool
}

// ErrInvalidConstraint is returned when a resource constraint payload or type is invalid.
var ErrInvalidConstraint = errors.New("policy: invalid resource constraint")

func absentValue(v any) bool {
	if v == nil {
		return true
	}
	switch rv := reflect.ValueOf(v); rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	default:
		return false
	}
}

func parseConstraint(c ResourceConstraint, resourceType string, actions []string, raw json.RawMessage) (ResourceGrantRule, error) {
	if absentValue(c) {
		return nil, fmt.Errorf("%w: no registered constraint for resource %q", ErrInvalidConstraint, resourceType)
	}
	if len(raw) == 0 || len(raw) > 64<<10 || !json.Valid(raw) || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, fmt.Errorf("%w: constraint_json must be a non-null JSON value <= 64 KiB", ErrInvalidConstraint)
	}
	rule, err := c.ParseGrant(raw, actions)
	if err != nil {
		return nil, err
	}
	if absentValue(rule) || rule.ResourceType() != resourceType {
		return nil, fmt.Errorf("%w: constraint returned wrong resource type", ErrInvalidConstraint)
	}
	return rule, nil
}
