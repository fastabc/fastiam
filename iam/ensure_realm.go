package iam

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
)

// EnsureRealmOnTx creates a requested business realm if absent. An existing
// but different configuration is a conflict, not an implicit edit or activation.
func (r *RealmRegistry) EnsureRealmOnTx(ctx context.Context, tx storage.Store, spec domainid.RealmSpec) (domainid.Realm, bool, error) {
	candidate, err := r.buildBusinessRealm(spec)
	if err != nil {
		return domainid.Realm{}, false, err
	}
	if err := verifyActiveRootScopeOnTx(ctx, tx, candidate.RootScopeID); err != nil {
		return domainid.Realm{}, false, err
	}
	existing, err := tx.GetRealm(ctx, candidate.ID)
	if err == nil {
		if !sameRealmSpec(existing, candidate) {
			return domainid.Realm{}, false, fmt.Errorf("%w: existing realm does not match requested configuration", domain.ErrConflict)
		}
		return existing, false, nil
	}
	if !errors.Is(err, domain.ErrNotFound) {
		return domainid.Realm{}, false, err
	}
	if err := tx.CreateRealm(ctx, candidate); err != nil {
		return domainid.Realm{}, false, err
	}
	saved, err := tx.GetRealm(ctx, candidate.ID)
	return saved, err == nil, err
}

func sameRealmSpec(existing, candidate domainid.Realm) bool {
	if existing.ID != candidate.ID || existing.Name != candidate.Name || existing.Description != candidate.Description || existing.System != candidate.System ||
		existing.Enabled != candidate.Enabled || existing.RootScopeID != candidate.RootScopeID || existing.SessionPolicy != candidate.SessionPolicy || !maps.Equal(existing.Metadata, candidate.Metadata) {
		return false
	}
	left, right := slices.Clone(existing.Boundary), slices.Clone(candidate.Boundary)
	slices.Sort(left)
	slices.Sort(right)
	if !slices.Equal(left, right) {
		return false
	}
	oldAuth, newAuth := existing.AuthPolicy.Clone(), candidate.AuthPolicy.Clone()
	oldRoles, newRoles := oldAuth.DefaultRoleIDs, newAuth.DefaultRoleIDs
	oldAuth.DefaultRoleIDs, newAuth.DefaultRoleIDs = nil, nil
	return slices.Equal(oldRoles, newRoles) &&
		oldAuth.ClientCredentialsEnabled == newAuth.ClientCredentialsEnabled &&
		oldAuth.PasswordLoginEnabled == newAuth.PasswordLoginEnabled &&
		oldAuth.PasswordPolicy == newAuth.PasswordPolicy &&
		oldAuth.MFAMode == newAuth.MFAMode &&
		oldAuth.SelfRegisterEnabled == newAuth.SelfRegisterEnabled &&
		oldAuth.AllowProfileUsername == newAuth.AllowProfileUsername
}
