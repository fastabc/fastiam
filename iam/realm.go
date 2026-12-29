package iam

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fastabc/fastiam/audit"
	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/syncx"
)

var realmIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// RealmUpdateGuard validates cross-domain invariants (e.g. Tenant.ScopeID inside Realm.RootScopeID)
// inside the same transaction before a business Realm update commits.
type RealmUpdateGuard func(ctx context.Context, tx storage.Store, before, after domainid.Realm) error

// RealmRegistry manages top-level isolated Realms with a PolicyVersion-keyed cache
// that invalidates immediately whenever any replica advances storage PolicyVersion.
type RealmRegistry struct {
	store storage.Store

	mu                sync.RWMutex
	version           int64
	loaded            bool
	byID              map[string]domainid.Realm
	flight            syncx.Singleflight[int64, map[string]domainid.Realm]
	onRetire          func(ctx context.Context, realmID string) error
	updateGuards      []RealmUpdateGuard
	boundaryValidator func([]string) error
	now               func() time.Time
	audit             *audit.Recorder
}

// AddUpdateGuard registers a transaction-scoped guard executed before a business Realm update commits.
func (r *RealmRegistry) AddUpdateGuard(g RealmUpdateGuard) {
	if g == nil {
		return
	}
	r.mu.Lock()
	r.updateGuards = append(r.updateGuards, g)
	r.mu.Unlock()
}

// SetOnRetire registers a post-commit hook invoked after a business Realm is retired via DeleteRealm.
func (r *RealmRegistry) SetOnRetire(fn func(ctx context.Context, realmID string) error) {
	r.mu.Lock()
	r.onRetire = fn
	r.mu.Unlock()
}

// SetBoundaryValidator registers an optional extra validator (such as policy.Engine.ValidateBusinessBoundary)
// so application-registered platform-reserved prefixes are enforced at Realm write time.
func (r *RealmRegistry) SetBoundaryValidator(fn func([]string) error) {
	r.mu.Lock()
	r.boundaryValidator = fn
	r.mu.Unlock()
}

// SetClock overrides the clock used for guards and audit timestamps.
func (r *RealmRegistry) SetClock(fn func() time.Time) {
	r.mu.Lock()
	r.now = fn
	r.mu.Unlock()
}

// SetAudit attaches an operational audit recorder for CreateRealm, UpdateRealm, and DeleteRealm.
func (r *RealmRegistry) SetAudit(aud *audit.Recorder) {
	r.mu.Lock()
	r.audit = aud
	r.mu.Unlock()
}

func (r *RealmRegistry) clock() time.Time {
	r.mu.RLock()
	fn := r.now
	r.mu.RUnlock()
	if fn != nil {
		return fn().UTC()
	}
	return time.Now().UTC()
}

func (r *RealmRegistry) auditRecorder() *audit.Recorder {
	r.mu.RLock()
	aud := r.audit
	r.mu.RUnlock()
	return aud
}

// NewRealmRegistry constructs a RealmRegistry backed by store.
func NewRealmRegistry(store storage.Store) *RealmRegistry {
	reg := &RealmRegistry{
		store: store,
	}
	reg.updateGuards = []RealmUpdateGuard{reg.guardRealmRootChange}
	return reg
}

// Invalidate clears the local process cache immediately.
func (r *RealmRegistry) Invalidate() {
	r.mu.Lock()
	r.loaded = false
	r.byID = nil
	r.mu.Unlock()
}

// NotifyPolicyVersion invalidates the local realm cache immediately when a higher
// storage PolicyVersion arrives (e.g. via cluster revision broadcast).
func (r *RealmRegistry) NotifyPolicyVersion(rev int64) {
	if rev <= 0 {
		return
	}
	r.mu.Lock()
	if r.loaded && rev > r.version {
		r.loaded = false
		r.byID = nil
	}
	r.mu.Unlock()
}

// Get retrieves a Realm by ID using the PolicyVersion-synchronized cache.
func (r *RealmRegistry) Get(ctx context.Context, id string) (domainid.Realm, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return domainid.Realm{}, ErrRealmNotFound
	}
	snapshot, err := r.loadSnapshot(ctx)
	if err != nil {
		return domainid.Realm{}, err
	}
	rm, ok := snapshot[id]
	if !ok {
		return domainid.Realm{}, ErrRealmNotFound
	}
	return rm.Clone(), nil
}

// List returns all Realms sorted by ID (with "system" first) using the PolicyVersion-synchronized cache.
func (r *RealmRegistry) List(ctx context.Context) ([]domainid.Realm, error) {
	snapshot, err := r.loadSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]domainid.Realm, 0, len(snapshot))
	for _, rm := range snapshot {
		out = append(out, rm.Clone())
	}
	slices.SortFunc(out, func(a, b domainid.Realm) int {
		if a.System != b.System {
			if a.System {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

func (r *RealmRegistry) loadSnapshot(ctx context.Context) (map[string]domainid.Realm, error) {
	ver, err := r.store.PolicyVersion(ctx)
	if err != nil {
		return nil, err
	}
	r.mu.RLock()
	if r.loaded && r.version >= ver && r.byID != nil {
		snap := r.byID
		r.mu.RUnlock()
		return snap, nil
	}
	r.mu.RUnlock()

	snap, _, err := r.flight.Do(ctx, ver, func(callCtx context.Context) (map[string]domainid.Realm, error) {
		r.mu.RLock()
		if r.loaded && r.version >= ver && r.byID != nil {
			cached := r.byID
			r.mu.RUnlock()
			return cached, nil
		}
		r.mu.RUnlock()

		buildCtx, cancel := context.WithTimeout(callCtx, 5*time.Second)
		defer cancel()

		var (
			snapVer int64
			next    map[string]domainid.Realm
		)
		if err := r.store.WithSnapshot(buildCtx, func(tx storage.Store) error {
			var snapErr error
			snapVer, snapErr = tx.PolicyVersion(buildCtx)
			if snapErr != nil {
				return snapErr
			}
			all, listErr := tx.ListRealms(buildCtx)
			if listErr != nil {
				return listErr
			}
			next = make(map[string]domainid.Realm, len(all))
			for _, rm := range all {
				next[rm.ID] = rm.Clone()
			}
			return nil
		}); err != nil {
			return nil, err
		}

		r.mu.Lock()
		if !r.loaded || snapVer >= r.version {
			r.version = snapVer
			r.byID = next
			r.loaded = true
		}
		out := r.byID
		r.mu.Unlock()
		return out, nil
	})
	if err != nil {
		return nil, err
	}
	return snap, nil
}

// NormalizeCookiePath computes the canonical CookiePath for a server basePath:
// "/" when basePath is empty, otherwise "/<trimmed>/".
func NormalizeCookiePath(basePath string) string {
	clean := strings.TrimRight(strings.TrimSpace(basePath), "/")
	if clean == "" {
		return "/"
	}
	if !strings.HasPrefix(clean, "/") {
		clean = "/" + clean
	}
	return clean + "/"
}

// EnsureSystemRealm idempotently creates or loads the built-in non-deletable "system" Realm.
// When created, SessionPolicy.CookiePath is "/" for empty basePath, or "<basePath>/" otherwise.
func (r *RealmRegistry) EnsureSystemRealm(ctx context.Context, basePath string) (domainid.Realm, error) {
	if existing, err := r.store.GetRealm(ctx, domainid.SystemRealmID); err == nil {
		r.Invalidate()
		return existing, nil
	} else if !errors.Is(err, domain.ErrNotFound) {
		return domainid.Realm{}, err
	}

	var result domainid.Realm
	_, err := r.store.WithPolicyTx(ctx, func(tx storage.Store) error {
		if existing, err := tx.GetRealm(ctx, domainid.SystemRealmID); err == nil {
			result = existing
			return nil
		} else if !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		sys := domainid.Realm{
			ID:            domainid.SystemRealmID,
			Name:          "System",
			Description:   "Built-in platform administration realm",
			System:        true,
			Enabled:       true,
			RootScopeID:   authz.RootScopeID,
			Boundary:      []string{"*"},
			AuthPolicy:    domainid.DefaultAuthPolicy(),
			SessionPolicy: domainid.DefaultSessionPolicy(domainid.SystemRealmID, basePath),
		}
		sys.SessionPolicy.CookiePath = NormalizeCookiePath(basePath)
		if err := tx.CreateRealm(ctx, sys); err != nil && !errors.Is(err, domain.ErrConflict) {
			return err
		}
		loaded, err := tx.GetRealm(ctx, domainid.SystemRealmID)
		if err != nil {
			return err
		}
		result = loaded
		return nil
	})
	if err != nil {
		return domainid.Realm{}, err
	}
	r.Invalidate()
	return result.Clone(), nil
}

// SeedRealmIfAbsent idempotently creates a business Realm only if it does not already exist.
// Existing configurations are never overwritten. Retired IDs are skipped and
// return the zero Realm, false, nil without advancing policy version.
