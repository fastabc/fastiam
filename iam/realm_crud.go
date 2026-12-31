package iam

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
)

// SeedRealmIfAbsent idempotently creates a business Realm only if it does not already exist.
// Existing configurations are never overwritten. Retired IDs are skipped and
// return the zero Realm, false, nil without advancing policy version.
func (r *RealmRegistry) SeedRealmIfAbsent(ctx context.Context, spec domainid.RealmSpec) (domainid.Realm, bool, error) {
	id := strings.ToLower(strings.TrimSpace(spec.ID))
	if !realmIDPattern.MatchString(id) || id == domainid.SystemRealmID {
		return domainid.Realm{}, false, fmt.Errorf("%w: invalid realm id %q", ErrInvalidRealm, spec.ID)
	}
	if existing, err := r.store.GetRealm(ctx, id); err == nil {
		return existing.Clone(), false, nil
	} else if !errors.Is(err, domain.ErrNotFound) {
		return domainid.Realm{}, false, err
	}

	candidate, err := r.buildBusinessRealm(spec)
	if err != nil {
		return domainid.Realm{}, false, err
	}

	var (
		result  domainid.Realm
		created bool
	)
	_, err = r.store.WithPolicyTx(ctx, func(tx storage.Store) error {
		if existing, err := tx.GetRealm(ctx, candidate.ID); err == nil {
			result = existing
			created = false
			return nil
		} else if !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		if err := verifyActiveRootScopeOnTx(ctx, tx, candidate.RootScopeID); err != nil {
			return err
		}
		if err := tx.CreateRealm(ctx, candidate); err != nil {
			if errors.Is(err, storage.ErrRealmRetired) || errors.Is(err, storage.ErrRealmNotEmpty) {
				return err
			}
			if errors.Is(err, domain.ErrConflict) {
				existing, e2 := tx.GetRealm(ctx, candidate.ID)
				if e2 != nil {
					return e2
				}
				result = existing
				created = false
				return nil
			}
			return err
		}
		loaded, err := tx.GetRealm(ctx, candidate.ID)
		if err != nil {
			return err
		}
		result = loaded
		created = true
		return nil
	})
	if errors.Is(err, storage.ErrRealmRetired) {
		return domainid.Realm{}, false, nil
	}
	if err != nil {
		return domainid.Realm{}, false, err
	}
	if created {
		r.Invalidate()
	}
	return result.Clone(), created, nil
}

// CreateRealmOnTx validates and persists a new business Realm on an existing transaction.
// Callers must call Invalidate() after the enclosing transaction commits.
func (r *RealmRegistry) CreateRealmOnTx(ctx context.Context, tx storage.Store, spec domainid.RealmSpec) (domainid.Realm, error) {
	candidate, err := r.buildBusinessRealm(spec)
	if err != nil {
		return domainid.Realm{}, err
	}
	if err := verifyActiveRootScopeOnTx(ctx, tx, candidate.RootScopeID); err != nil {
		return domainid.Realm{}, err
	}
	if err := tx.CreateRealm(ctx, candidate); err != nil {
		return domainid.Realm{}, err
	}
	loaded, err := tx.GetRealm(ctx, candidate.ID)
	if err != nil {
		return domainid.Realm{}, err
	}
	return loaded.Clone(), nil
}

// CreateRealm validates and persists a new business Realm, advancing PolicyVersion.
func (r *RealmRegistry) CreateRealm(ctx context.Context, spec domainid.RealmSpec) (domainid.Realm, error) {
	var created domainid.Realm
	aud := r.auditRecorder()
	_, err := runAuditedTx(ctx, r.store, aud, func(tx storage.Store) error {
		var err error
		created, err = r.CreateRealmOnTx(ctx, tx, spec)
		if err != nil {
			return err
		}
		if aud != nil {
			actorID, actorName := auditActorFromContext(ctx, "")
			return aud.RecordOnTx(ctx, tx, domainaudit.Input{
				RealmID:      domainid.SystemRealmID,
				ActorID:      actorID,
				ActorName:    actorName,
				ScopeID:      created.RootScopeID,
				ResourceType: "realm",
				ResourceID:   created.ID,
				Action:       domainaudit.ActionRealmCreate,
				Target:       created.ID,
				Result:       domainaudit.OutcomeSuccess,
				After:        created,
				OccurredAt:   r.clock(),
			})
		}
		return nil
	}, true)
	if err != nil {
		return domainid.Realm{}, err
	}
	r.Invalidate()
	return created.Clone(), nil
}

// UpdateRealmOnTx updates an existing Realm on an existing transaction and returns (before, after).
// Callers must call Invalidate() after the enclosing transaction commits.
func (r *RealmRegistry) UpdateRealmOnTx(ctx context.Context, tx storage.Store, updated domainid.Realm) (domainid.Realm, domainid.Realm, error) {
	id := strings.ToLower(strings.TrimSpace(updated.ID))
	if id == "" {
		return domainid.Realm{}, domainid.Realm{}, fmt.Errorf("%w: realm id is required", ErrInvalidRealm)
	}
	existing, err := tx.GetRealm(ctx, id)
	if errors.Is(err, domain.ErrNotFound) {
		return domainid.Realm{}, domainid.Realm{}, ErrRealmNotFound
	}
	if err != nil {
		return domainid.Realm{}, domainid.Realm{}, err
	}

	next := existing.Clone()
	if name := strings.TrimSpace(updated.Name); name != "" {
		next.Name = name
	}
	next.Description = strings.TrimSpace(updated.Description)
	next.AuthPolicy, err = normalizeAuthPolicy(updated.AuthPolicy)
	if err != nil {
		return domainid.Realm{}, domainid.Realm{}, err
	}
	next.SessionPolicy = normalizeSessionPolicy(next.ID, updated.SessionPolicy, existing.SessionPolicy)
	if updated.Metadata != nil {
		next.Metadata = maps.Clone(updated.Metadata)
	}

	if existing.System {
		if !updated.Enabled {
			return domainid.Realm{}, domainid.Realm{}, ErrSystemRealmImmutable
		}
		next.System = true
		next.Enabled = true
		next.RootScopeID = authz.RootScopeID
		next.Boundary = []string{"*"}
	} else {
		next.System = false
		next.Enabled = updated.Enabled
		rootScope := strings.TrimSpace(updated.RootScopeID)
		if rootScope == "" {
			return domainid.Realm{}, domainid.Realm{}, fmt.Errorf("%w: root_scope_id is required", ErrInvalidRealm)
		}
		boundary, err := r.validateBusinessBoundary(updated.Boundary)
		if err != nil {
			return domainid.Realm{}, domainid.Realm{}, err
		}
		next.RootScopeID = rootScope
		next.Boundary = boundary

		r.mu.RLock()
		guards := slices.Clone(r.updateGuards)
		r.mu.RUnlock()
		for _, g := range guards {
			if err := g(ctx, tx, existing, next); err != nil {
				return domainid.Realm{}, domainid.Realm{}, err
			}
		}
	}

	if err := tx.UpdateRealm(ctx, next); err != nil {
		return domainid.Realm{}, domainid.Realm{}, err
	}
	loaded, err := tx.GetRealm(ctx, id)
	if err != nil {
		return domainid.Realm{}, domainid.Realm{}, err
	}
	return existing.Clone(), loaded.Clone(), nil
}

// UpdateRealm updates an existing Realm inside WithPolicyTx so caches across all replicas invalidate immediately.
func (r *RealmRegistry) UpdateRealm(ctx context.Context, updated domainid.Realm) (domainid.Realm, error) {
	var saved domainid.Realm
	aud := r.auditRecorder()
	_, err := runAuditedTx(ctx, r.store, aud, func(tx storage.Store) error {
		var (
			before domainid.Realm
			err    error
		)
		before, saved, err = r.UpdateRealmOnTx(ctx, tx, updated)
		if err != nil {
			return err
		}
		if aud != nil {
			actorID, actorName := auditActorFromContext(ctx, "")
			return aud.RecordOnTx(ctx, tx, domainaudit.Input{
				RealmID:      domainid.SystemRealmID,
				ActorID:      actorID,
				ActorName:    actorName,
				ScopeID:      saved.RootScopeID,
				ResourceType: "realm",
				ResourceID:   saved.ID,
				Action:       domainaudit.ActionRealmUpdate,
				Target:       saved.ID,
				Result:       domainaudit.OutcomeSuccess,
				Before:       before,
				After:        saved,
				OccurredAt:   r.clock(),
			})
		}
		return nil
	}, true)
	if err != nil {
		return domainid.Realm{}, err
	}
	r.Invalidate()
	return saved.Clone(), nil
}

// DeleteRealmOnTx retires an empty business Realm and permanently reserves its ID.
// Callers must call Invalidate() after the enclosing transaction commits.
func (r *RealmRegistry) DeleteRealmOnTx(ctx context.Context, tx storage.Store, id string) (domainid.Realm, error) {
	id = strings.ToLower(strings.TrimSpace(id))
	if id == "" {
		return domainid.Realm{}, ErrRealmNotFound
	}
	if id == domainid.SystemRealmID {
		return domainid.Realm{}, ErrSystemRealmImmutable
	}
	existing, err := tx.GetRealm(ctx, id)
	if errors.Is(err, domain.ErrNotFound) {
		return domainid.Realm{}, ErrRealmNotFound
	}
	if err != nil {
		return domainid.Realm{}, err
	}
	if existing.System {
		return domainid.Realm{}, ErrSystemRealmImmutable
	}
	if err := tx.DeleteRealm(ctx, id); err != nil {
		return domainid.Realm{}, err
	}
	return existing.Clone(), nil
}

// DeleteRealm retires an empty business Realm inside WithPolicyTx. Non-empty Realms must be disabled instead.
func (r *RealmRegistry) DeleteRealm(ctx context.Context, id string) error {
	var deleted domainid.Realm
	aud := r.auditRecorder()
	_, err := runAuditedTx(ctx, r.store, aud, func(tx storage.Store) error {
		var txErr error
		deleted, txErr = r.DeleteRealmOnTx(ctx, tx, id)
		if txErr != nil {
			return txErr
		}
		if aud != nil {
			actorID, actorName := auditActorFromContext(ctx, "")
			return aud.RecordOnTx(ctx, tx, domainaudit.Input{
				RealmID:      domainid.SystemRealmID,
				ActorID:      actorID,
				ActorName:    actorName,
				ScopeID:      deleted.RootScopeID,
				ResourceType: "realm",
				ResourceID:   deleted.ID,
				Action:       domainaudit.ActionRealmDelete,
				Target:       deleted.ID,
				Result:       domainaudit.OutcomeSuccess,
				Before:       deleted,
				OccurredAt:   r.clock(),
			})
		}
		return nil
	}, true)
	if err != nil {
		return err
	}
	r.Invalidate()
	r.mu.RLock()
	hook := r.onRetire
	r.mu.RUnlock()
	if hook != nil && deleted.ID != "" {
		return hook(ctx, deleted.ID)
	}
	return nil
}
