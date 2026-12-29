package scope

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/cryptox"
)

// Service manages the Typed Scope Tree with schema enforcement, depth bounds, and materialized paths.
type Service struct {
	store        storage.Store
	schema       authz.ScopeSchema
	mu           sync.RWMutex
	onPurge      func(ctx context.Context, scopeIDs []string) error
	anchorGuards []AnchorGuard
}

// NewService constructs a scope tree service.
func NewService(store storage.Store, schema authz.ScopeSchema) *Service {
	return &Service{store: store, schema: schema.Clone()}
}

// SetOnPurge registers a post-commit hook invoked with all purged scope IDs when Purge succeeds.
func (s *Service) SetOnPurge(fn func(ctx context.Context, scopeIDs []string) error) {
	s.mu.Lock()
	s.onPurge = fn
	s.mu.Unlock()
}

// AddAnchorGuard registers a transaction-scoped AnchorGuard checked before move, soft-delete, and purge.
func (s *Service) AddAnchorGuard(g AnchorGuard) {
	if g == nil {
		return
	}
	s.mu.Lock()
	s.anchorGuards = append(s.anchorGuards, g)
	s.mu.Unlock()
}

func (s *Service) snapshotGuards() []AnchorGuard {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.anchorGuards) == 0 {
		return nil
	}
	out := make([]AnchorGuard, len(s.anchorGuards))
	copy(out, s.anchorGuards)
	return out
}

func (s *Service) snapshotOnPurge() func(ctx context.Context, scopeIDs []string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.onPurge
}

func collectSubtreeIDs(target authz.ScopeNode, subtree []authz.ScopeNode) []string {
	seen := make(map[string]struct{}, len(subtree)+1)
	out := make([]string, 0, len(subtree)+1)
	if target.ID != "" {
		seen[target.ID] = struct{}{}
		out = append(out, target.ID)
	}
	for _, n := range subtree {
		if n.ID == "" {
			continue
		}
		if _, ok := seen[n.ID]; ok {
			continue
		}
		seen[n.ID] = struct{}{}
		out = append(out, n.ID)
	}
	return out
}

// Schema returns an independent copy of the active authz.ScopeSchema.
func (s *Service) Schema() authz.ScopeSchema { return s.schema.Clone() }

// EnsureRoot idempotently creates the root scope node ("root").
func (s *Service) EnsureRoot(ctx context.Context, name string) (authz.ScopeNode, error) {
	if n, err := s.store.GetScopeNode(ctx, authz.RootScopeID); err == nil {
		return n, nil
	} else if !errors.Is(err, domain.ErrNotFound) {
		return authz.ScopeNode{}, err
	}
	if strings.TrimSpace(name) == "" {
		name = "Root"
	}
	root := authz.ScopeNode{
		ID:       authz.RootScopeID,
		ParentID: "",
		Kind:     authz.ScopeKindPlatform,
		Slug:     "root",
		Name:     name,
	}
	_, err := s.store.WithPolicyTx(ctx, func(tx storage.Store) error {
		if err := tx.CreateScopeNode(ctx, root); err != nil && !errors.Is(err, domain.ErrConflict) {
			return err
		}
		return nil
	})
	if err != nil {
		return authz.ScopeNode{}, err
	}
	return s.store.GetScopeNode(ctx, authz.RootScopeID)
}

const maxScopePathBytes = 700

func normalizeScopeBoundary(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	clean := make([]string, 0, len(raw))
	for _, entry := range raw {
		p := strings.TrimSpace(entry)
		if err := domain.ValidatePermissionRule(p); err != nil {
			return nil, fmt.Errorf("%w: invalid scope boundary %q: %w", domain.ErrInvalid, entry, err)
		}
		clean = append(clean, p)
	}
	return clean, nil
}

// CreateNodeOnTx validates authz.ScopeSchema, custom ID/Path invariants, and authz.MaxScopeDepth, then creates a new child node on tx.
func (s *Service) CreateNodeOnTx(ctx context.Context, tx storage.Store, n authz.ScopeNode) (authz.ScopeNode, error) {
	n.ID = strings.TrimSpace(n.ID)
	n.Path = strings.TrimSpace(n.Path)
	n.ParentID = strings.TrimSpace(n.ParentID)
	if n.ParentID == "" && n.ID != authz.RootScopeID {
		n.ParentID = authz.RootScopeID
	}
	maxDepth := s.schema.EffectiveMaxDepth()
	if n.ParentID != "" {
		parent, err := tx.GetScopeNode(ctx, n.ParentID)
		if err != nil {
			return authz.ScopeNode{}, err
		}
		if n.Path != "" {
			rawPath := strings.TrimRight(n.Path, "/")
			prefix := parent.Path + "/"
			if !strings.HasPrefix(rawPath, prefix) {
				return authz.ScopeNode{}, fmt.Errorf("%w: path %q must start with parent path %q", authz.ErrInvalidScopePath, n.Path, prefix)
			}
			tail := strings.TrimPrefix(rawPath, prefix)
			if tail == "" || strings.Contains(tail, "/") {
				return authz.ScopeNode{}, fmt.Errorf("%w: path %q must specify a single child segment under %q", authz.ErrInvalidScopePath, n.Path, parent.Path)
			}
			if err := authz.ValidateScopeID(tail); err != nil {
				return authz.ScopeNode{}, err
			}
			if n.ID == "" {
				n.ID = tail
			} else if n.ID != tail {
				return authz.ScopeNode{}, fmt.Errorf("%w: path %q does not match parent %q and id %q", authz.ErrInvalidScopePath, n.Path, parent.Path, n.ID)
			}
		}
		if n.ID == "" {
			id, err := cryptox.RandomID("scp")
			if err != nil {
				return authz.ScopeNode{}, err
			}
			n.ID = id
		}
		if n.ID == authz.RootScopeID {
			return authz.ScopeNode{}, fmt.Errorf("%w: %q is reserved for the root scope", authz.ErrInvalidScopeID, n.ID)
		}
		if err := authz.ValidateScopeID(n.ID); err != nil {
			return authz.ScopeNode{}, err
		}
		if len(parent.Path)+1+len(n.ID) > maxScopePathBytes {
			return authz.ScopeNode{}, fmt.Errorf("%w: materialized path exceeds %d bytes", authz.ErrInvalidScopePath, maxScopePathBytes)
		}
		if parent.Depth+1 > maxDepth {
			return authz.ScopeNode{}, authz.ErrMaxDepthExceeded
		}
		if err := s.schema.ValidateChild(string(parent.Kind), string(n.Kind)); err != nil {
			return authz.ScopeNode{}, err
		}
	} else {
		if err := authz.ValidateScopeID(n.ID); err != nil {
			return authz.ScopeNode{}, err
		}
		if n.Path != "" && strings.TrimRight(n.Path, "/") != "/"+n.ID {
			return authz.ScopeNode{}, fmt.Errorf("%w: root path %q must equal %q", authz.ErrInvalidScopePath, n.Path, "/"+n.ID)
		}
	}
	boundary, err := normalizeScopeBoundary(n.Boundary)
	if err != nil {
		return authz.ScopeNode{}, err
	}
	n.Boundary = boundary
	if err := tx.CreateScopeNode(ctx, n); err != nil {
		return authz.ScopeNode{}, err
	}
	return tx.GetScopeNode(ctx, n.ID)
}

// CreateNode creates a new child node under parentID after validating authz.ScopeSchema and authz.MaxScopeDepth.
func (s *Service) CreateNode(ctx context.Context, n authz.ScopeNode) (authz.ScopeNode, error) {
	var created authz.ScopeNode
	_, err := s.store.WithPolicyTx(ctx, func(tx storage.Store) error {
		var err error
		created, err = s.CreateNodeOnTx(ctx, tx, n)
		return err
	})
	return created, err
}

// UpdateNodeOnTx updates mutable attributes on an active ScopeNode inside an existing transaction and returns (before, after).
func (s *Service) UpdateNodeOnTx(ctx context.Context, tx storage.Store, n authz.ScopeNode) (authz.ScopeNode, authz.ScopeNode, error) {
	existing, err := tx.GetScopeNode(ctx, n.ID)
	if err != nil {
		return authz.ScopeNode{}, authz.ScopeNode{}, err
	}
	cleanBoundary, err := normalizeScopeBoundary(n.Boundary)
	if err != nil {
		return authz.ScopeNode{}, authz.ScopeNode{}, err
	}
	before := existing.Clone()
	// Keep structural hierarchy fields immutable via UpdateNode (use MoveSubtree to relocate).
	existing.Name = n.Name
	if n.Slug != "" {
		existing.Slug = n.Slug
	}
	existing.Boundary = cleanBoundary
	existing.OwnerID = n.OwnerID
	existing.Attributes = n.Attributes
	if err := tx.UpdateScopeNode(ctx, existing); err != nil {
		return authz.ScopeNode{}, authz.ScopeNode{}, err
	}
	updated, err := tx.GetScopeNode(ctx, existing.ID)
	if err != nil {
		return authz.ScopeNode{}, authz.ScopeNode{}, err
	}
	return before, updated, nil
}

// UpdateNode updates mutable attributes (Name, Slug, Boundary, OwnerID, Attributes) on an active ScopeNode.
func (s *Service) UpdateNode(ctx context.Context, n authz.ScopeNode) (authz.ScopeNode, error) {
	var updated authz.ScopeNode
	_, err := s.store.WithPolicyTx(ctx, func(tx storage.Store) error {
		var err error
		_, updated, err = s.UpdateNodeOnTx(ctx, tx, n)
		return err
	})
	return updated, err
}

// MoveSubtreeOnTx relocates nodeID under newParentID on an existing transaction and returns (before, after).
func (s *Service) MoveSubtreeOnTx(ctx context.Context, tx storage.Store, nodeID, newParentID string) (authz.ScopeNode, authz.ScopeNode, error) {
	if nodeID == authz.RootScopeID {
		return authz.ScopeNode{}, authz.ScopeNode{}, authz.ErrRootImmutable
	}
	maxDepth := s.schema.EffectiveMaxDepth()
	node, err := tx.GetScopeNode(ctx, nodeID)
	if err != nil {
		return authz.ScopeNode{}, authz.ScopeNode{}, err
	}
	if node.ParentID == "" {
		return authz.ScopeNode{}, authz.ScopeNode{}, authz.ErrRootImmutable
	}
	newParent, err := tx.GetScopeNode(ctx, newParentID)
	if err != nil {
		return authz.ScopeNode{}, authz.ScopeNode{}, err
	}
	if newParent.ID == node.ID || strings.HasPrefix(newParent.Path, node.Path+"/") {
		return authz.ScopeNode{}, authz.ScopeNode{}, authz.ErrScopeCycle
	}
	if err := s.schema.ValidateChild(string(newParent.Kind), string(node.Kind)); err != nil {
		return authz.ScopeNode{}, authz.ScopeNode{}, err
	}
	subtree, err := tx.ListScopeNodes(ctx, storage.ScopeFilter{RootPath: node.Path, IncludeDeleted: true})
	if err != nil {
		return authz.ScopeNode{}, authz.ScopeNode{}, err
	}
	maxRelDepth := 0
	newNodePathLen := len(newParent.Path) + 1 + len(node.ID)
	if newNodePathLen > maxScopePathBytes {
		return authz.ScopeNode{}, authz.ScopeNode{}, fmt.Errorf("%w: materialized path exceeds %d bytes", authz.ErrInvalidScopePath, maxScopePathBytes)
	}
	for _, cur := range subtree {
		if d := cur.Depth - node.Depth; d > maxRelDepth {
			maxRelDepth = d
		}
		if cur.ID != node.ID && strings.HasPrefix(cur.Path, node.Path+"/") {
			relSuffix := strings.TrimPrefix(cur.Path, node.Path)
			if newNodePathLen+len(relSuffix) > maxScopePathBytes {
				return authz.ScopeNode{}, authz.ScopeNode{}, fmt.Errorf("%w: materialized path exceeds %d bytes", authz.ErrInvalidScopePath, maxScopePathBytes)
			}
		}
	}
	if newParent.Depth+1+maxRelDepth > maxDepth {
		return authz.ScopeNode{}, authz.ScopeNode{}, authz.ErrMaxDepthExceeded
	}
	if err := ensureSubtreeNotAnchoredByRealm(ctx, tx, node, subtree); err != nil {
		return authz.ScopeNode{}, authz.ScopeNode{}, err
	}
	if err := ensureMovePreservesRealmBoundary(ctx, tx, node.Path, newParent.Path); err != nil {
		return authz.ScopeNode{}, authz.ScopeNode{}, err
	}
	guards := s.snapshotGuards()
	if len(guards) > 0 {
		subtreeIDs := collectSubtreeIDs(node, subtree)
		for _, g := range guards {
			if err := g.BeforeMove(ctx, tx, node, newParent, subtreeIDs); err != nil {
				return authz.ScopeNode{}, authz.ScopeNode{}, err
			}
		}
	}
	if err := tx.MoveScopeSubtree(ctx, nodeID, newParentID); err != nil {
		return authz.ScopeNode{}, authz.ScopeNode{}, err
	}
	moved, err := tx.GetScopeNode(ctx, nodeID)
	if err != nil {
		return authz.ScopeNode{}, authz.ScopeNode{}, err
	}
	return node, moved, nil
}

// MoveSubtree moves nodeID under newParentID inside a policy transaction,
// validating authz.ScopeSchema, cycle-freedom, and authz.MaxScopeDepth across the entire subtree.
func (s *Service) MoveSubtree(ctx context.Context, nodeID, newParentID string) (authz.ScopeNode, error) {
	var moved authz.ScopeNode
	_, err := s.store.WithPolicyTx(ctx, func(tx storage.Store) error {
		var err error
		_, moved, err = s.MoveSubtreeOnTx(ctx, tx, nodeID, newParentID)
		return err
	})
	return moved, err
}

// ensureMovePreservesRealmBoundary rejects moving a node across any non-system
// Realm's RootScopeID boundary so scopes cannot be shifted into or out of another realm.
func ensureMovePreservesRealmBoundary(ctx context.Context, tx storage.Store, oldPath, newParentPath string) error {
	realms, err := tx.ListRealms(ctx)
	if err != nil {
		return err
	}
	for _, rm := range realms {
		if rm.System || rm.RootScopeID == "" || rm.RootScopeID == authz.RootScopeID {
			continue
		}
		rootNode, err := tx.GetScopeNode(ctx, rm.RootScopeID)
		if errors.Is(err, domain.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if IsWithinSubtree(oldPath, rootNode.Path) != IsWithinSubtree(newParentPath, rootNode.Path) {
			return fmt.Errorf("%w: move crosses boundary of realm %q (root_scope_id=%q)", storage.ErrScopeAnchoredRealm, rm.ID, rm.RootScopeID)
		}
	}
	return nil
}

// ensureSubtreeNotAnchoredByRealm rejects deleting or purging any scope whose subtree
// contains an active non-system Realm's RootScopeID.
func ensureSubtreeNotAnchoredByRealm(ctx context.Context, tx storage.Store, target authz.ScopeNode, subtree []authz.ScopeNode) error {
	realms, err := tx.ListRealms(ctx)
	if err != nil {
		return err
	}
	if len(realms) == 0 {
		return nil
	}
	inSubtree := make(map[string]struct{}, len(subtree)+1)
	inSubtree[target.ID] = struct{}{}
	for _, n := range subtree {
		inSubtree[n.ID] = struct{}{}
	}
	for _, rm := range realms {
		if rm.System || rm.RootScopeID == "" || rm.RootScopeID == authz.RootScopeID {
			continue
		}
		if _, anchored := inSubtree[rm.RootScopeID]; anchored {
			return fmt.Errorf("%w: scope %q anchors realm %q (root_scope_id=%q)", storage.ErrScopeAnchoredRealm, target.ID, rm.ID, rm.RootScopeID)
		}
	}
	return nil
}

// SoftDeleteOnTx soft-deletes a node and its active descendants inside an existing transaction,
// rejecting the global root and any subtree anchoring an active business Realm's RootScopeID.
func (s *Service) SoftDeleteOnTx(ctx context.Context, tx storage.Store, id string) error {
	if id == authz.RootScopeID {
		return authz.ErrRootImmutable
	}
	target, err := tx.GetScopeNode(ctx, id)
	if err != nil {
		return err
	}
	subtree, err := tx.ListScopeNodes(ctx, storage.ScopeFilter{RootPath: target.Path, IncludeDeleted: true})
	if err != nil {
		return err
	}
	if err := ensureSubtreeNotAnchoredByRealm(ctx, tx, target, subtree); err != nil {
		return err
	}
	guards := s.snapshotGuards()
	if len(guards) > 0 {
		subtreeIDs := collectSubtreeIDs(target, subtree)
		for _, g := range guards {
			if err := g.BeforeSoftDelete(ctx, tx, target, subtreeIDs); err != nil {
				return err
			}
		}
	}
	return tx.SoftDeleteScopeNode(ctx, id)
}

// SoftDelete moves a node and its active descendants to the recycle bin.
func (s *Service) SoftDelete(ctx context.Context, id string) error {
	if id == authz.RootScopeID {
		return authz.ErrRootImmutable
	}
	_, err := s.store.WithPolicyTx(ctx, func(tx storage.Store) error {
		return s.SoftDeleteOnTx(ctx, tx, id)
	})
	return err
}

// RestoreOnTx restores a soft-deleted node and its deleted subtree inside an existing transaction.
func (s *Service) RestoreOnTx(ctx context.Context, tx storage.Store, id string) error {
	return tx.RestoreScopeNode(ctx, id)
}

// Restore restores a soft-deleted node and its deleted subtree from the recycle bin.
func (s *Service) Restore(ctx context.Context, id string) error {
	_, err := s.store.WithPolicyTx(ctx, func(tx storage.Store) error {
		return s.RestoreOnTx(ctx, tx, id)
	})
	return err
}

// PurgeSubtreeOnTx permanently deletes a soft-deleted node and its subtree inside an existing
// transaction, returning all purged scope IDs so callers can trigger module/host cleanup hooks.
func (s *Service) PurgeSubtreeOnTx(ctx context.Context, tx storage.Store, id string) ([]string, error) {
	if id == authz.RootScopeID {
		return nil, authz.ErrRootImmutable
	}
	deletedNodes, err := tx.ListScopeNodes(ctx, storage.ScopeFilter{DeletedOnly: true})
	if err != nil {
		return nil, err
	}
	var (
		target authz.ScopeNode
		found  bool
	)
	for _, n := range deletedNodes {
		if n.ID == id {
			target = n
			found = true
			break
		}
	}
	if !found {
		return nil, tx.PurgeScopeNode(ctx, id)
	}
	subtree, err := tx.ListScopeNodes(ctx, storage.ScopeFilter{RootPath: target.Path, IncludeDeleted: true})
	if err != nil {
		return nil, err
	}
	if err := ensureSubtreeNotAnchoredByRealm(ctx, tx, target, subtree); err != nil {
		return nil, err
	}
	subtreeIDs := collectSubtreeIDs(target, subtree)
	guards := s.snapshotGuards()
	if len(guards) > 0 {
		for _, g := range guards {
			if err := g.BeforePurge(ctx, tx, target, subtreeIDs); err != nil {
				return nil, err
			}
		}
	}
	if err := tx.PurgeScopeNode(ctx, id); err != nil {
		return nil, err
	}
	return subtreeIDs, nil
}

// Purge permanently deletes a soft-deleted node and its scoped policy/group/credential/module state,
// then invokes any registered post-commit scope purge hook with the purged subtree IDs.
func (s *Service) Purge(ctx context.Context, id string) error {
	if id == authz.RootScopeID {
		return authz.ErrRootImmutable
	}
	var purgedIDs []string
	_, err := s.store.WithPolicyTx(ctx, func(tx storage.Store) error {
		var txErr error
		purgedIDs, txErr = s.PurgeSubtreeOnTx(ctx, tx, id)
		return txErr
	})
	if err != nil {
		return err
	}
	return s.NotifyPurged(ctx, purgedIDs)
}

// NotifyPurged runs the host hook after a caller-owned purge transaction commits.
func (s *Service) NotifyPurged(ctx context.Context, purgedIDs []string) error {
	if onPurge := s.snapshotOnPurge(); onPurge != nil && len(purgedIDs) > 0 {
		return onPurge(ctx, purgedIDs)
	}
	return nil
}

// AncestorIDs extracts the ordered chain of ancestor ScopeNode IDs from a materialized path.
func AncestorIDs(path string) []string {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

// IsWithinSubtree reports whether targetPath is equal to or inside ancestorPath.
func IsWithinSubtree(targetPath, ancestorPath string) bool {
	if ancestorPath == "" || targetPath == "" {
		return false
	}
	return targetPath == ancestorPath || strings.HasPrefix(targetPath, ancestorPath+"/")
}
