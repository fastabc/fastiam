package scope

import (
	"context"

	"github.com/fastabc/fastiam/domain/authz"
	storage "github.com/fastabc/fastiam/store"
)

// AnchorGuard validates external domain anchor invariants (e.g. Spaces, Sites)
// inside scope mutation transactions before structural changes commit.
type AnchorGuard interface {
	BeforeMove(ctx context.Context, tx storage.Store, node, newParent authz.ScopeNode, subtreeIDs []string) error
	BeforeSoftDelete(ctx context.Context, tx storage.Store, target authz.ScopeNode, subtreeIDs []string) error
	BeforePurge(ctx context.Context, tx storage.Store, target authz.ScopeNode, subtreeIDs []string) error
}
