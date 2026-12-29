package kv

import (
	"context"
	"time"

	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/pagex"
)

// --- ScopeStore ---

func (t *kvTx) CreateScopeNode(ctx context.Context, n authz.ScopeNode) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	if err := t.st.CreateScopeNode(n); err != nil {
		return err
	}
	t.markDirty()
	return nil
}
func (t *kvTx) GetScopeNode(ctx context.Context, id string) (authz.ScopeNode, error) {
	if err := ctx.Err(); err != nil {
		return authz.ScopeNode{}, err
	}
	return t.st.GetScopeNode(id)
}
func (t *kvTx) GetScopeNodesByIDs(ctx context.Context, ids []string) ([]authz.ScopeNode, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return t.st.GetScopeNodesByIDs(ids), nil
}
func (t *kvTx) ListScopeNodes(ctx context.Context, f store.ScopeFilter) ([]authz.ScopeNode, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return t.st.ListScopeNodes(f), nil
}
func (t *kvTx) UpdateScopeNode(ctx context.Context, n authz.ScopeNode) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	if err := t.st.UpdateScopeNode(n); err != nil {
		return err
	}
	t.markDirty()
	return nil
}
func (t *kvTx) MoveScopeSubtree(ctx context.Context, nodeID, newParentID string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	if err := t.st.MoveScopeSubtree(nodeID, newParentID); err != nil {
		return err
	}
	t.markDirty()
	return nil
}
func (t *kvTx) SoftDeleteScopeNode(ctx context.Context, id string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	if err := t.st.SoftDeleteScopeNode(id); err != nil {
		return err
	}
	t.markDirty()
	return nil
}
func (t *kvTx) RestoreScopeNode(ctx context.Context, id string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	if err := t.st.RestoreScopeNode(id); err != nil {
		return err
	}
	t.markDirty()
	return nil
}
func (t *kvTx) PurgeScopeNode(ctx context.Context, id string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	if err := t.st.PurgeScopeNode(id); err != nil {
		return err
	}
	t.markDirty()
	return nil
}

// --- PolicyStore ---

func (t *kvTx) UpsertRole(ctx context.Context, r authz.PolicyRole) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	if err := t.st.UpsertRole(r); err != nil {
		return err
	}
	t.markDirty()
	return nil
}
func (t *kvTx) GetRole(ctx context.Context, id string) (authz.PolicyRole, error) {
	if err := ctx.Err(); err != nil {
		return authz.PolicyRole{}, err
	}
	return t.st.GetRole(id)
}
func (t *kvTx) ListRoles(ctx context.Context, f store.RoleFilter) ([]authz.PolicyRole, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return t.st.ListRoles(f), nil
}
func (t *kvTx) DeleteRole(ctx context.Context, id string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	if err := t.st.DeleteRole(id); err != nil {
		return err
	}
	t.markDirty()
	return nil
}
func (t *kvTx) CreateBinding(ctx context.Context, b authz.PolicyBinding) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	if err := t.st.CreateBinding(b); err != nil {
		return err
	}
	t.markDirty()
	return nil
}
func (t *kvTx) GetBinding(ctx context.Context, id string) (authz.PolicyBinding, error) {
	if err := ctx.Err(); err != nil {
		return authz.PolicyBinding{}, err
	}
	return t.st.GetBinding(id)
}
func (t *kvTx) ListBindingsByScopes(ctx context.Context, r string, ids []string) ([]authz.PolicyBinding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return t.st.ListBindingsByScopes(r, ids), nil
}
func (t *kvTx) ListAllBindings(ctx context.Context) ([]authz.PolicyBinding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return t.st.ListAllBindings(), nil
}
func (t *kvTx) PageBindings(ctx context.Context, f store.BindingFilter) (pagex.Page[authz.PolicyBinding], error) {
	if err := ctx.Err(); err != nil {
		return pagex.Page[authz.PolicyBinding]{}, err
	}
	return t.st.PageBindings(f), nil
}
func (t *kvTx) DeleteBinding(ctx context.Context, id string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	if err := t.st.DeleteBinding(id); err != nil {
		return err
	}
	t.markDirty()
	return nil
}
func (t *kvTx) CreateGrant(ctx context.Context, g authz.ResourceGrant) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	if err := t.st.CreateGrant(g); err != nil {
		return err
	}
	t.markDirty()
	return nil
}
func (t *kvTx) GetGrant(ctx context.Context, id string) (authz.ResourceGrant, error) {
	if err := ctx.Err(); err != nil {
		return authz.ResourceGrant{}, err
	}
	return t.st.GetGrant(id)
}
func (t *kvTx) ListGrantsForResource(ctx context.Context, r, sc, rt, rid string) ([]authz.ResourceGrant, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return t.st.ListGrantsForResource(r, sc, rt, rid), nil
}
func (t *kvTx) PageGrants(ctx context.Context, f store.GrantFilter) (pagex.Page[authz.ResourceGrant], error) {
	if err := ctx.Err(); err != nil {
		return pagex.Page[authz.ResourceGrant]{}, err
	}
	return t.st.PageGrants(f), nil
}
func (t *kvTx) DeleteGrant(ctx context.Context, id string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	if err := t.st.DeleteGrant(id); err != nil {
		return err
	}
	t.markDirty()
	return nil
}

// --- AuditStore ---

func (t *kvTx) AppendAudit(ctx context.Context, ev domainaudit.Event) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.AppendAudit(ev)
}
func (t *kvTx) PageAudits(ctx context.Context, f store.AuditEventFilter) (pagex.Page[domainaudit.Event], error) {
	if err := ctx.Err(); err != nil {
		return pagex.Page[domainaudit.Event]{}, err
	}
	return t.st.PageAudits(f), nil
}
func (t *kvTx) PruneAudits(ctx context.Context, before time.Time) (int64, error) {
	if err := t.writeCheck(ctx); err != nil {
		return 0, err
	}
	return t.st.PruneAudits(before), nil
}
func (t *kvTx) AppendLoginEvent(ctx context.Context, ev domainaudit.LoginEvent) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.AppendLoginEvent(ev)
}
func (t *kvTx) PageLoginEvents(ctx context.Context, f store.LoginEventFilter) (pagex.Page[domainaudit.LoginEvent], error) {
	if err := ctx.Err(); err != nil {
		return pagex.Page[domainaudit.LoginEvent]{}, err
	}
	return t.st.PageLoginEvents(f), nil
}
func (t *kvTx) PruneLoginEvents(ctx context.Context, before time.Time) (int64, error) {
	if err := t.writeCheck(ctx); err != nil {
		return 0, err
	}
	return t.st.PruneLoginEvents(before), nil
}
