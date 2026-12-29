package gormstore

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	"github.com/fastabc/fastiam/store"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func (s *Store) CreateScopeNode(ctx context.Context, n authz.ScopeNode) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	err := s.runDBTx(ctx, func(db *gorm.DB) error {
		if n.ParentID == "" {
			n.Path = "/" + n.ID
			n.Depth = 0
		} else {
			var parent scopeNodeModel
			if err := db.Take(&parent, "id = ? AND deleted_at_epoch = 0", n.ParentID).Error; err != nil {
				return s.mapErr(err)
			}
			n.Path = parent.Path + "/" + n.ID
			n.Depth = parent.Depth + 1
		}
		now := time.Now().UTC()
		if n.CreatedAt.IsZero() {
			n.CreatedAt = now
		}
		n.UpdatedAt = n.CreatedAt
		m := scopeNodeModel{
			ID: n.ID, ParentID: n.ParentID, Path: n.Path, Depth: n.Depth, Kind: string(n.Kind), Slug: n.Slug, Name: n.Name,
			BoundaryJSON: mustMarshal(n.Boundary, "[]"), OwnerID: n.OwnerID,
			AttributesJSON: mustMarshal(n.Attributes, "{}"), CreatedAt: n.CreatedAt, UpdatedAt: n.UpdatedAt,
		}
		return s.mapErr(db.Create(&m).Error)
	})
	if err == nil {
		s.markPolicyDirty()
	}
	return err
}

func (s *Store) GetScopeNode(ctx context.Context, id string) (authz.ScopeNode, error) {
	var m scopeNodeModel
	if err := s.db.WithContext(ctx).Take(&m, "id = ? AND deleted_at_epoch = 0", id).Error; err != nil {
		return authz.ScopeNode{}, s.mapErr(err)
	}
	return toScopeNode(m)
}

func (s *Store) GetScopeNodesByIDs(ctx context.Context, ids []string) ([]authz.ScopeNode, error) {
	if len(ids) == 0 {
		return []authz.ScopeNode{}, nil
	}
	seen := make(map[string]struct{}, len(ids))
	unique := make([]string, 0, len(ids))
	for _, id := range ids {
		if id == "" {
			continue
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			unique = append(unique, id)
		}
	}
	if len(unique) == 0 {
		return []authz.ScopeNode{}, nil
	}
	out := make([]authz.ScopeNode, 0, len(unique))
	for batch := range slices.Chunk(unique, 500) {
		var models []scopeNodeModel
		if err := s.db.WithContext(ctx).
			Where("deleted_at_epoch = 0 AND id IN ?", batch).
			Find(&models).Error; err != nil {
			return nil, err
		}
		for _, m := range models {
			n, err := toScopeNode(m)
			if err != nil {
				return nil, err
			}
			out = append(out, n)
		}
	}
	slices.SortFunc(out, func(a, b authz.ScopeNode) int {
		if a.Depth != b.Depth {
			return a.Depth - b.Depth
		}
		return strings.Compare(a.Path, b.Path)
	})
	return out, nil
}

func (s *Store) ListScopeNodes(ctx context.Context, filter store.ScopeFilter) ([]authz.ScopeNode, error) {
	q := s.db.WithContext(ctx).Model(&scopeNodeModel{})
	switch {
	case filter.DeletedOnly:
		q = q.Where("deleted_at_epoch <> 0")
	case !filter.IncludeDeleted:
		q = q.Where("deleted_at_epoch = 0")
	}
	if filter.ParentID != "" {
		q = q.Where("parent_id = ?", filter.ParentID)
	}
	if filter.Kind != "" {
		q = q.Where("kind = ?", filter.Kind)
	}
	if rootPath := strings.TrimRight(filter.RootPath, "/"); rootPath != "" {
		q = q.Where("(path = ? OR path LIKE ? ESCAPE '!')", rootPath, escapeLike(rootPath)+"/%")
	}
	var models []scopeNodeModel
	if err := q.Order("depth ASC, path ASC").Find(&models).Error; err != nil {
		return nil, err
	}
	out := make([]authz.ScopeNode, 0, len(models))
	for _, m := range models {
		n, err := toScopeNode(m)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func (s *Store) UpdateScopeNode(ctx context.Context, n authz.ScopeNode) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	n.UpdatedAt = time.Now().UTC()
	res := s.db.WithContext(ctx).Model(&scopeNodeModel{}).Where("id = ? AND deleted_at_epoch = 0", n.ID).Updates(map[string]any{
		"kind": n.Kind, "slug": n.Slug, "name": n.Name, "boundary_json": mustMarshal(n.Boundary, "[]"),
		"owner_id": n.OwnerID, "attributes_json": mustMarshal(n.Attributes, "{}"), "updated_at": n.UpdatedAt,
	})
	err := s.checkAffectedOrExists(ctx, res, &scopeNodeModel{}, "id = ? AND deleted_at_epoch = 0", n.ID)
	if err == nil {
		s.markPolicyDirty()
	}
	return err
}

func (s *Store) MoveScopeSubtree(ctx context.Context, nodeID, newParentID string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	err := s.runDBTx(ctx, func(db *gorm.DB) error {
		var node scopeNodeModel
		if err := db.Take(&node, "id = ? AND deleted_at_epoch = 0", nodeID).Error; err != nil {
			return s.mapErr(err)
		}
		if node.ParentID == "" {
			return fmt.Errorf("%w: %w", domain.ErrConflict, authz.ErrRootImmutable)
		}
		var newParent scopeNodeModel
		if err := db.Take(&newParent, "id = ? AND deleted_at_epoch = 0", newParentID).Error; err != nil {
			return s.mapErr(err)
		}
		if newParent.ID == node.ID || strings.HasPrefix(newParent.Path, node.Path+"/") {
			return fmt.Errorf("%w: %w", domain.ErrConflict, authz.ErrScopeCycle)
		}
		oldPath, newPath, depthDelta, now := node.Path, newParent.Path+"/"+node.ID, (newParent.Depth+1)-node.Depth, time.Now().UTC()

		var subtree []scopeNodeModel
		if err := db.Where("path = ? OR path LIKE ? ESCAPE '!'", oldPath, escapeLike(oldPath)+"/%").Find(&subtree).Error; err != nil {
			return err
		}
		for _, cur := range subtree {
			updates := map[string]any{"updated_at": now}
			if cur.ID == node.ID {
				updates["parent_id"], updates["path"], updates["depth"] = newParentID, newPath, newParent.Depth+1
			} else {
				updates["path"], updates["depth"] = newPath+strings.TrimPrefix(cur.Path, oldPath), cur.Depth+depthDelta
			}
			if err := db.Model(&scopeNodeModel{}).Where("id = ?", cur.ID).Updates(updates).Error; err != nil {
				return s.mapErr(err)
			}
		}
		return nil
	})
	if err == nil {
		s.markPolicyDirty()
	}
	return err
}

func ensureSubtreeUnanchored(db *gorm.DB, subtreeIDs []string) error {
	for batch := range slices.Chunk(subtreeIDs, 500) {
		var anchoredCount int64
		if err := db.Model(&realmModel{}).
			Where("retired_at IS NULL AND ? = ? AND root_scope_id IN ?", clause.Column{Name: "system"}, false, batch).
			Count(&anchoredCount).Error; err != nil {
			return err
		}
		if anchoredCount > 0 {
			return store.ErrScopeAnchoredRealm
		}
	}
	return nil
}

func (s *Store) SoftDeleteScopeNode(ctx context.Context, id string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	err := s.runDBTx(ctx, func(db *gorm.DB) error {
		var node scopeNodeModel
		if err := db.Take(&node, "id = ? AND deleted_at_epoch = 0", id).Error; err != nil {
			return s.mapErr(err)
		}
		if node.ParentID == "" {
			return fmt.Errorf("%w: %w", domain.ErrConflict, authz.ErrRootImmutable)
		}
		var subtreeIDs []string
		if err := db.Model(&scopeNodeModel{}).
			Where("deleted_at_epoch = 0 AND (path = ? OR path LIKE ? ESCAPE '!')", node.Path, escapeLike(node.Path)+"/%").
			Pluck("id", &subtreeIDs).Error; err != nil {
			return err
		}
		if err := ensureSubtreeUnanchored(db, subtreeIDs); err != nil {
			return err
		}
		now := time.Now().UTC()
		return db.Model(&scopeNodeModel{}).
			Where("deleted_at_epoch = 0 AND (path = ? OR path LIKE ? ESCAPE '!')", node.Path, escapeLike(node.Path)+"/%").
			Updates(map[string]any{"deleted_at": &now, "deleted_at_epoch": nextDeletedEpoch(now), "updated_at": now}).Error
	})
	if err == nil {
		s.markPolicyDirty()
	}
	return err
}

func (s *Store) RestoreScopeNode(ctx context.Context, id string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	err := s.runDBTx(ctx, func(db *gorm.DB) error {
		var node scopeNodeModel
		if err := db.Take(&node, "id = ? AND deleted_at_epoch <> 0", id).Error; err != nil {
			return s.mapErr(err)
		}
		if node.ParentID != "" {
			var parent scopeNodeModel
			if err := db.Take(&parent, "id = ? AND deleted_at_epoch = 0", node.ParentID).Error; err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					return domain.ErrConflict
				}
				return err
			}
		}
		now := time.Now().UTC()
		res := db.Model(&scopeNodeModel{}).
			Where("deleted_at_epoch = ? AND (path = ? OR path LIKE ? ESCAPE '!')", node.DeletedAtEpoch, node.Path, escapeLike(node.Path)+"/%").
			Updates(map[string]any{"deleted_at": nil, "deleted_at_epoch": 0, "updated_at": now})
		return s.mapErr(res.Error)
	})
	if err == nil {
		s.markPolicyDirty()
	}
	return err
}

func (s *Store) PurgeScopeNode(ctx context.Context, id string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	err := s.runDBTx(ctx, func(db *gorm.DB) error {
		var node scopeNodeModel
		if err := db.Take(&node, "id = ?", id).Error; err != nil {
			return s.mapErr(err)
		}
		if node.ParentID == "" {
			return fmt.Errorf("%w: %w", domain.ErrConflict, authz.ErrRootImmutable)
		}
		if node.DeletedAtEpoch == 0 {
			return domain.ErrConflict
		}
		var subtreeIDs []string
		if err := db.Model(&scopeNodeModel{}).
			Where("path = ? OR path LIKE ? ESCAPE '!'", node.Path, escapeLike(node.Path)+"/%").
			Pluck("id", &subtreeIDs).Error; err != nil {
			return err
		}
		if len(subtreeIDs) == 0 {
			return domain.ErrNotFound
		}
		if err := ensureSubtreeUnanchored(db, subtreeIDs); err != nil {
			return err
		}
		for batch := range slices.Chunk(subtreeIDs, 500) {
			var groupIDs []string
			if err := db.Model(&groupModel{}).Where("scope_id IN ?", batch).Pluck("id", &groupIDs).Error; err != nil {
				return err
			}
			for gBatch := range slices.Chunk(groupIDs, 500) {
				if err := db.Where("group_id IN ?", gBatch).Delete(&groupMemberModel{}).Error; err != nil {
					return err
				}
			}
			for _, model := range []any{&policyBindingModel{}, &resourceGrantModel{}, &groupModel{}, &invitationModel{}, &credentialModel{}} {
				if err := db.Where("scope_id IN ?", batch).Delete(model).Error; err != nil {
					return err
				}
			}
			if err := db.Where("scope_id IN ? AND ? = ?", batch, clause.Column{Name: "built_in"}, false).Delete(&policyRoleModel{}).Error; err != nil {
				return err
			}
			if err := db.Where("id IN ?", batch).Delete(&scopeNodeModel{}).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		s.markPolicyDirty()
	}
	return err
}
