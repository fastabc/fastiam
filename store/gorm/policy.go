package gormstore

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/pagex"
)

func (s *Store) UpsertRole(ctx context.Context, r authz.PolicyRole) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	now := time.Now().UTC()
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	r.UpdatedAt = now
	if r.Rules == nil {
		r.Rules = map[string]authz.Effect{}
	}
	m := policyRoleModel{
		ID: r.ID, RealmID: r.RealmID, ScopeID: r.ScopeID, SystemRealmOnly: r.SystemRealmOnly,
		AllowedScopeKindsJSON: mustMarshal(r.AllowedScopeKinds, "[]"), Name: r.Name, Description: r.Description,
		BuiltIn: r.BuiltIn, InheritsFrom: r.InheritsFrom, RulesJSON: mustMarshal(r.Rules, "{}"),
		ConditionJSON: r.ConditionJSON, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
	db := s.db.WithContext(ctx)
	result := db.Model(&policyRoleModel{}).Where(map[string]any{
		"id": m.ID, "realm_id": m.RealmID, "scope_id": m.ScopeID,
		"system_realm_only": m.SystemRealmOnly, "built_in": m.BuiltIn,
	}).Select("AllowedScopeKindsJSON", "Name", "Description", "InheritsFrom", "RulesJSON", "ConditionJSON", "UpdatedAt").Updates(&m)
	if result.Error != nil {
		return s.mapErr(result.Error)
	}
	if result.RowsAffected != 0 {
		s.markPolicyDirty()
		return nil
	}
	if s.adapter != nil && s.adapter.NeedsMySQLRowsAffectedRecheck() {
		exists, err := hasReference(db, &policyRoleModel{},
			"id = ? AND realm_id = ? AND scope_id = ? AND system_realm_only = ? AND built_in = ?",
			m.ID, m.RealmID, m.ScopeID, m.SystemRealmOnly, m.BuiltIn)
		if err != nil {
			return s.mapErr(err)
		}
		if exists {
			s.markPolicyDirty()
			return nil
		}
	}
	err := s.mapErr(db.Create(&m).Error)
	if err == nil {
		s.markPolicyDirty()
	}
	return err
}

func (s *Store) GetRole(ctx context.Context, id string) (authz.PolicyRole, error) {
	var m policyRoleModel
	if err := s.db.WithContext(ctx).Take(&m, "id = ?", id).Error; err != nil {
		return authz.PolicyRole{}, s.mapErr(err)
	}
	return toPolicyRole(m)
}

func (s *Store) ListRoles(ctx context.Context, filter store.RoleFilter) ([]authz.PolicyRole, error) {
	q := s.db.WithContext(ctx).Model(&policyRoleModel{})
	if filter.RealmID != "" {
		if filter.IncludeShared {
			q = q.Where("(realm_id = ? OR realm_id = '')", filter.RealmID)
		} else {
			q = q.Where("realm_id = ?", filter.RealmID)
		}
	}
	if filter.ScopeID != "" {
		q = q.Where("scope_id = ?", filter.ScopeID)
	}
	if filter.SystemRealmOnly != nil {
		q = q.Where("system_realm_only = ?", *filter.SystemRealmOnly)
	}
	var models []policyRoleModel
	if err := q.Order("id ASC").Find(&models).Error; err != nil {
		return nil, err
	}
	out := make([]authz.PolicyRole, 0, len(models))
	for _, m := range models {
		r, err := toPolicyRole(m)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func (s *Store) DeleteRole(ctx context.Context, id string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	if !s.transaction {
		return s.WithTx(ctx, func(tx store.Store) error { return tx.DeleteRole(ctx, id) })
	}
	db := s.db.WithContext(ctx)
	var role policyRoleModel
	if err := s.withRowUpdateLock(db).Select("id").Take(&role, "id = ?", id).Error; err != nil {
		return s.mapErr(err)
	}
	for _, check := range []struct {
		model any
		cond  string
		args  []any
		err   error
	}{
		{&policyBindingModel{}, "role_id = ?", []any{role.ID}, store.ErrRoleHasBindings},
		{&policyRoleModel{}, "inherits_from = ?", []any{role.ID}, store.ErrRoleHasChildren},
		{&invitationModel{}, "role_id = ? AND status = ? AND expires_at > ?", []any{role.ID, domainid.InvitationPending, time.Now().UTC()}, store.ErrRoleHasInvitations},
	} {
		exists, err := hasReference(db, check.model, check.cond, check.args...)
		if err != nil {
			return err
		}
		if exists {
			return check.err
		}
	}
	err := s.checkAffected(db.Delete(&policyRoleModel{}, "id = ?", role.ID))
	if err == nil {
		s.markPolicyDirty()
	}
	return err
}

// --- Policy Bindings ---

func (s *Store) CreateBinding(ctx context.Context, b authz.PolicyBinding) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	if b.CreatedAt.IsZero() {
		b.CreatedAt = time.Now().UTC()
	}
	m := policyBindingModel{
		ID: b.ID, ScopeID: b.ScopeID, RealmID: b.RealmID, SubjectType: string(b.SubjectType), SubjectID: b.SubjectID,
		RoleID: b.RoleID, Inheritable: b.Inheritable, StartsAt: b.StartsAt, ExpiresAt: b.ExpiresAt, Reason: b.Reason, CreatedAt: b.CreatedAt,
	}
	err := s.mapErr(s.db.WithContext(ctx).Create(&m).Error)
	if err == nil {
		s.markPolicyDirty()
	}
	return err
}

func (s *Store) GetBinding(ctx context.Context, id string) (authz.PolicyBinding, error) {
	var m policyBindingModel
	if err := s.db.WithContext(ctx).Take(&m, "id = ?", id).Error; err != nil {
		return authz.PolicyBinding{}, s.mapErr(err)
	}
	return toPolicyBinding(m), nil
}

func (s *Store) ListBindingsByScopes(ctx context.Context, realmID string, scopeIDs []string) ([]authz.PolicyBinding, error) {
	if strings.TrimSpace(realmID) == "" || len(scopeIDs) == 0 {
		return []authz.PolicyBinding{}, nil
	}
	seen := make(map[string]struct{}, len(scopeIDs))
	unique := make([]string, 0, len(scopeIDs))
	for _, id := range scopeIDs {
		if id == "" {
			continue
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			unique = append(unique, id)
		}
	}
	if len(unique) == 0 {
		return []authz.PolicyBinding{}, nil
	}
	out := make([]authz.PolicyBinding, 0)
	for batch := range slices.Chunk(unique, 500) {
		q := s.db.WithContext(ctx).Model(&policyBindingModel{}).Where("realm_id = ? AND scope_id IN ?", realmID, batch)
		var models []policyBindingModel
		if err := q.Order("id ASC").Find(&models).Error; err != nil {
			return nil, err
		}
		for _, m := range models {
			out = append(out, toPolicyBinding(m))
		}
	}
	slices.SortFunc(out, func(a, b authz.PolicyBinding) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

func (s *Store) ListAllBindings(ctx context.Context) ([]authz.PolicyBinding, error) {
	var models []policyBindingModel
	if err := s.db.WithContext(ctx).Order("id ASC").Find(&models).Error; err != nil {
		return nil, err
	}
	out := make([]authz.PolicyBinding, 0, len(models))
	for _, m := range models {
		out = append(out, toPolicyBinding(m))
	}
	return out, nil
}

func (s *Store) PageBindings(ctx context.Context, filter store.BindingFilter) (pagex.Page[authz.PolicyBinding], error) {
	if filter.ScopeIDs != nil && len(filter.ScopeIDs) == 0 {
		return makePage[authz.PolicyBinding](nil, 0, filter.Limit, filter.Offset), nil
	}
	q := s.db.WithContext(ctx).Model(&policyBindingModel{})
	if filter.RealmID != "" {
		q = q.Where("realm_id = ?", filter.RealmID)
	}
	if filter.ScopeID != "" {
		q = q.Where("scope_id = ?", filter.ScopeID)
	}
	if len(filter.ScopeIDs) > 0 {
		q = whereChunkedIn(q, "scope_id", filter.ScopeIDs)
	}
	if filter.SubjectType != "" {
		q = q.Where("subject_type = ?", string(filter.SubjectType))
	}
	if filter.SubjectID != "" {
		q = q.Where("subject_id = ?", filter.SubjectID)
	}
	if filter.RoleID != "" {
		q = q.Where("role_id = ?", filter.RoleID)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return pagex.Page[authz.PolicyBinding]{}, err
	}
	var models []policyBindingModel
	if err := applyPage(q.Order("id ASC"), filter.Limit, filter.Offset).Find(&models).Error; err != nil {
		return pagex.Page[authz.PolicyBinding]{}, err
	}
	items := make([]authz.PolicyBinding, 0, len(models))
	for _, m := range models {
		items = append(items, toPolicyBinding(m))
	}
	return makePage(items, int(total), filter.Limit, filter.Offset), nil
}

func (s *Store) DeleteBinding(ctx context.Context, id string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	err := s.checkAffected(s.db.WithContext(ctx).Delete(&policyBindingModel{}, "id = ?", id))
	if err == nil {
		s.markPolicyDirty()
	}
	return err
}

// --- Resource Grants ---

func (s *Store) CreateGrant(ctx context.Context, g authz.ResourceGrant) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	if g.CreatedAt.IsZero() {
		g.CreatedAt = time.Now().UTC()
	}
	var cj *string
	if len(g.ConstraintJSON) > 0 {
		v := string(g.ConstraintJSON)
		cj = &v
	}
	m := resourceGrantModel{
		ID: g.ID, ScopeID: g.ScopeID, RealmID: g.RealmID, ResourceType: g.ResourceType, ResourceID: g.ResourceID,
		SubjectType: string(g.SubjectType), SubjectID: g.SubjectID, Action: g.Action, Effect: string(g.Effect),
		ConstraintJSON: cj, StartsAt: g.StartsAt, ExpiresAt: g.ExpiresAt, Reason: g.Reason, CreatedAt: g.CreatedAt,
	}
	err := s.mapErr(s.db.WithContext(ctx).Create(&m).Error)
	if err == nil {
		s.markPolicyDirty()
	}
	return err
}

func (s *Store) GetGrant(ctx context.Context, id string) (authz.ResourceGrant, error) {
	var m resourceGrantModel
	if err := s.db.WithContext(ctx).Take(&m, "id = ?", id).Error; err != nil {
		return authz.ResourceGrant{}, s.mapErr(err)
	}
	return toResourceGrant(m)
}

func (s *Store) ListGrantsForResource(ctx context.Context, realmID, scopeID, resourceType, resourceID string) ([]authz.ResourceGrant, error) {
	if strings.TrimSpace(realmID) == "" {
		return []authz.ResourceGrant{}, nil
	}
	q := s.db.WithContext(ctx).Model(&resourceGrantModel{}).
		Where("realm_id = ? AND scope_id = ? AND resource_type = ? AND resource_id = ?", realmID, scopeID, resourceType, resourceID)
	var models []resourceGrantModel
	if err := q.Order("id ASC").Find(&models).Error; err != nil {
		return nil, err
	}
	out := make([]authz.ResourceGrant, 0, len(models))
	for _, m := range models {
		g, err := toResourceGrant(m)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, nil
}

func (s *Store) PageGrants(ctx context.Context, filter store.GrantFilter) (pagex.Page[authz.ResourceGrant], error) {
	if filter.ScopeIDs != nil && len(filter.ScopeIDs) == 0 {
		return makePage[authz.ResourceGrant](nil, 0, filter.Limit, filter.Offset), nil
	}
	q := s.db.WithContext(ctx).Model(&resourceGrantModel{})
	if filter.RealmID != "" {
		q = q.Where("realm_id = ?", filter.RealmID)
	}
	if filter.ScopeID != "" {
		q = q.Where("scope_id = ?", filter.ScopeID)
	}
	if len(filter.ScopeIDs) > 0 {
		q = whereChunkedIn(q, "scope_id", filter.ScopeIDs)
	}
	if filter.ResourceType != "" {
		q = q.Where("resource_type = ?", filter.ResourceType)
	}
	if filter.ResourceID != "" {
		q = q.Where("resource_id = ?", filter.ResourceID)
	}
	if filter.SubjectType != "" {
		q = q.Where("subject_type = ?", string(filter.SubjectType))
	}
	if filter.SubjectID != "" {
		q = q.Where("subject_id = ?", filter.SubjectID)
	}
	if filter.Action != "" {
		q = q.Where("action = ?", filter.Action)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return pagex.Page[authz.ResourceGrant]{}, err
	}
	var models []resourceGrantModel
	if err := applyPage(q.Order("id ASC"), filter.Limit, filter.Offset).Find(&models).Error; err != nil {
		return pagex.Page[authz.ResourceGrant]{}, err
	}
	items := make([]authz.ResourceGrant, 0, len(models))
	for _, m := range models {
		g, err := toResourceGrant(m)
		if err != nil {
			return pagex.Page[authz.ResourceGrant]{}, err
		}
		items = append(items, g)
	}
	return makePage(items, int(total), filter.Limit, filter.Offset), nil
}

func (s *Store) DeleteGrant(ctx context.Context, id string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	err := s.checkAffected(s.db.WithContext(ctx).Delete(&resourceGrantModel{}, "id = ?", id))
	if err == nil {
		s.markPolicyDirty()
	}
	return err
}
