// Package store defines the 12 pure IAM persistence ports and table prefix options.
// It depends solely on fastiam/domain and the Go standard library.
package store

import (
	"errors"

	"github.com/fastabc/fastiam/domain"
)

var (
	// ErrReadOnlySnapshot is returned when a mutation or write transaction is attempted on a WithSnapshot handle.
	ErrReadOnlySnapshot = errors.New("store: write attempted inside read-only snapshot")

	// Lifecycle conflicts wrap domain.ErrConflict (and their domain sentinel where applicable).
	ErrRealmNotEmpty      = lifecycleConflict{msg: "store: realm has dependent records; disable it or remove dependencies first", extra: domain.ErrRealmNotEmpty}
	ErrRealmRetired       = lifecycleConflict{msg: "store: realm ID has been retired; choose a new ID", extra: domain.ErrRealmRetired}
	ErrGroupHasChildren   = lifecycleConflict{msg: "store: group has children; move or remove them first"}
	ErrGroupHasBindings   = lifecycleConflict{msg: "store: group has role bindings; remove them first"}
	ErrGroupHasGrants     = lifecycleConflict{msg: "store: group has resource grants; remove them first"}
	ErrRoleHasBindings    = lifecycleConflict{msg: "store: role has bindings; remove them first"}
	ErrRoleHasChildren    = lifecycleConflict{msg: "store: role is inherited by another role; detach the derived role first"}
	ErrRoleHasInvitations = lifecycleConflict{msg: "store: role is assigned by pending invitations; revoke them first"}
	ErrScopeAnchoredRealm = lifecycleConflict{msg: "store: scope anchors an active business realm; detach or retire the realm first"}
)

type lifecycleConflict struct {
	msg   string
	extra error
}

func (e lifecycleConflict) Error() string { return e.msg }
func (e lifecycleConflict) Unwrap() []error {
	if e.extra != nil {
		return []error{domain.ErrConflict, e.extra}
	}
	return []error{domain.ErrConflict}
}
