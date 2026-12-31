package kv

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastkit/objstore"
)

// ObjectChanges builds one deterministic, atomic IAM KV write set for an
// explicit physical namespace. It does not submit writes. A nil value deletes,
// a non-nil empty value writes zero bytes; expected-only keys are assertions.
// limit zero means no additional backend limit; a positive limit includes reads.
// The caller owns cancellation, transaction submission, fencing and visibility.
func ObjectChanges(cfg ObjectStoreConfig, prefix string, expected map[string]int64, changes map[string][]byte, limit int) ([]objstore.Change, error) {
	cfg, err := cfg.normalized()
	if err != nil {
		return nil, err
	}
	if limit < 0 {
		return nil, fmt.Errorf("%w: negative transaction limit", domain.ErrInvalid)
	}
	// Either map by itself is a lower bound on the union. Reject overlarge
	// inputs without allocating or copying a potentially unbounded write set.
	if limit > 0 && (len(expected) > limit || len(changes) > limit) {
		return nil, objstore.ErrTransactionTooLarge
	}
	keys := make(map[string]struct{}, len(expected)+len(changes))
	for k := range expected {
		if !strings.HasPrefix(k, prefix) {
			return nil, domain.ErrInvalid
		}
		keys[k] = struct{}{}
	}
	for k := range changes {
		if !strings.HasPrefix(k, prefix) {
			return nil, domain.ErrInvalid
		}
		keys[k] = struct{}{}
	}
	if limit > 0 && len(keys) > limit {
		return nil, objstore.ErrTransactionTooLarge
	}
	ops := make([]objstore.Change, 0, len(keys))
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		rev, check := expected[k]
		data, write := changes[k]
		op := objstore.Change{Object: objstore.Object{Key: objstore.Key{Scope: cfg.Scope, Kind: cfg.Kind, Name: k}, Revision: rev, Data: slices.Clone(data)}, Unconditional: !check}
		op.CheckOnly = !write || (data == nil && check && rev == 0)
		op.Delete = data == nil && !op.CheckOnly
		ops = append(ops, op)
	}
	if err := objstore.ValidateChanges(ops); err != nil {
		if errors.Is(err, objstore.ErrConflict) {
			return nil, domain.ErrConflict
		}
		return nil, err
	}
	return ops, nil
}
