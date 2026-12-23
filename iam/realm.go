package iam

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
)

var realmIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

type realmSnapshotFlight struct {
	done chan struct{}
	ver  int64
	snap map[string]domainid.Realm
	err  error
}

// RealmUpdateGuard validates cross-domain invariants (e.g. Tenant.ScopeID inside Realm.RootScopeID)
// inside the same transaction before a business Realm update commits.
type RealmUpdateGuard func(ctx context.Context, tx storage.Store, before, after domainid.Realm) error

// RealmRegistry manages top-level isolated Realms with a PolicyVersion-keyed cache
// that invalidates immediately whenever any replica advances storage PolicyVersion.
type RealmRegistry struct {
	store storage.Store

	mu           sync.RWMutex
	version      int64
	loaded       bool
	byID         map[string]domainid.Realm
	inflight     *realmSnapshotFlight
	onRetire     func(ctx context.Context, realmID string) error
	updateGuards []RealmUpdateGuard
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

// NewRealmRegistry constructs a RealmRegistry backed by store.
func NewRealmRegistry(store storage.Store) *RealmRegistry {
	return &RealmRegistry{
		store:        store,
		updateGuards: []RealmUpdateGuard{guardRealmRootChange},
	}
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

	for {
		r.mu.Lock()
		if r.loaded && r.version >= ver && r.byID != nil {
			snap := r.byID
			r.mu.Unlock()
			return snap, nil
		}
		if f := r.inflight; f != nil {
			r.mu.Unlock()
			select {
			case <-f.done:
				if f.err == nil && f.snap != nil && f.ver >= ver {
					return f.snap, nil
				}
				if f.err != nil && !errors.Is(f.err, context.Canceled) && !errors.Is(f.err, context.DeadlineExceeded) {
					return nil, f.err
				}
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		f := &realmSnapshotFlight{done: make(chan struct{}), ver: ver}
		r.inflight = f
		r.mu.Unlock()

		var out map[string]domainid.Realm
		func() {
			defer func() {
				r.mu.Lock()
				if f.err == nil && f.snap != nil {
					if !r.loaded || ver >= r.version {
						r.version = ver
						r.byID = f.snap
						r.loaded = true
					}
					out = r.byID
				}
				r.inflight = nil
				close(f.done)
				r.mu.Unlock()
			}()
			buildCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			all, listErr := r.store.ListRealms(buildCtx)
			if listErr != nil {
				f.err = listErr
				return
			}
			next := make(map[string]domainid.Realm, len(all))
			for _, rm := range all {
				next[rm.ID] = rm.Clone()
			}
			f.snap = next
		}()
		if f.err != nil {
			return nil, f.err
		}
		return out, nil
	}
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

	candidate, err := buildBusinessRealm(spec)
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
	candidate, err := buildBusinessRealm(spec)
	if err != nil {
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
	_, err := r.store.WithPolicyTx(ctx, func(tx storage.Store) error {
		var err error
		created, err = r.CreateRealmOnTx(ctx, tx, spec)
		return err
	})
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
		boundary, err := ValidateBusinessBoundary(updated.Boundary)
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
	_, err := r.store.WithPolicyTx(ctx, func(tx storage.Store) error {
		var err error
		_, saved, err = r.UpdateRealmOnTx(ctx, tx, updated)
		return err
	})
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
	_, err := r.store.WithPolicyTx(ctx, func(tx storage.Store) error {
		var txErr error
		deleted, txErr = r.DeleteRealmOnTx(ctx, tx, id)
		return txErr
	})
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

// ValidateBusinessBoundary enforces that a non-system Realm's permission boundary is non-empty,
// syntactically valid, never contains "*" wildcard, and never grants reserved platform prefixes.
func ValidateBusinessBoundary(boundary []string) ([]string, error) {
	out, err := domain.ValidateBusinessBoundary(boundary)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidBoundary, err)
	}
	return out, nil
}

func buildBusinessRealm(spec domainid.RealmSpec) (domainid.Realm, error) {
	id := strings.ToLower(strings.TrimSpace(spec.ID))
	if !realmIDPattern.MatchString(id) || id == domainid.SystemRealmID {
		return domainid.Realm{}, fmt.Errorf("%w: invalid realm id %q", ErrInvalidRealm, spec.ID)
	}
	rootScope := strings.TrimSpace(spec.RootScopeID)
	if rootScope == "" {
		return domainid.Realm{}, fmt.Errorf("%w: root_scope_id is required", ErrInvalidRealm)
	}
	boundary, err := ValidateBusinessBoundary(spec.Boundary)
	if err != nil {
		return domainid.Realm{}, err
	}
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		name = id
	}
	enabled := true
	if spec.Enabled != nil {
		enabled = *spec.Enabled
	}
	authPol := domainid.DefaultAuthPolicy()
	if spec.AuthPolicy != nil {
		authPol, err = normalizeAuthPolicy(*spec.AuthPolicy)
		if err != nil {
			return domainid.Realm{}, err
		}
	}
	defSess := domainid.DefaultSessionPolicy(id, "")
	sessPol := defSess
	if spec.SessionPolicy != nil {
		sessPol = normalizeSessionPolicy(id, *spec.SessionPolicy, defSess)
	}
	return domainid.Realm{
		ID:            id,
		Name:          name,
		Description:   strings.TrimSpace(spec.Description),
		System:        false,
		Enabled:       enabled,
		RootScopeID:   rootScope,
		Boundary:      boundary,
		AuthPolicy:    authPol,
		SessionPolicy: sessPol,
		Metadata:      maps.Clone(spec.Metadata),
	}, nil
}

func normalizeAuthPolicy(p domainid.AuthPolicy) (domainid.AuthPolicy, error) {
	out := p.Clone()
	normPW := toAuthkitPasswordPolicy(out.PasswordPolicy).Normalized()
	out.PasswordPolicy = domainid.PasswordPolicy{
		MinLength:           normPW.MinLength,
		RequireUppercase:    normPW.RequireUppercase,
		RequireLowercase:    normPW.RequireLowercase,
		RequireDigit:        normPW.RequireDigit,
		RequireSpecial:      normPW.RequireSpecial,
		MaxFailedAttempts:   normPW.MaxFailedAttempts,
		LockDurationMinutes: normPW.LockDurationMinutes,
	}
	switch out.MFAMode {
	case "":
		out.MFAMode = domainid.MFAModeOptional
	case domainid.MFAModeOff, domainid.MFAModeOptional, domainid.MFAModeRequired:
	default:
		return domainid.AuthPolicy{}, fmt.Errorf("%w: invalid mfa_mode %q", ErrInvalidRealm, out.MFAMode)
	}
	cleanRoles := make([]string, 0, len(out.DefaultRoleIDs))
	seen := make(map[string]struct{}, len(out.DefaultRoleIDs))
	for _, rid := range out.DefaultRoleIDs {
		rid = strings.TrimSpace(rid)
		if rid == "" {
			continue
		}
		if _, dup := seen[rid]; !dup {
			seen[rid] = struct{}{}
			cleanRoles = append(cleanRoles, rid)
		}
	}
	out.DefaultRoleIDs = cleanRoles
	return out, nil
}

func normalizeSessionPolicy(realmID string, in, fallback domainid.SessionPolicy) domainid.SessionPolicy {
	out := in
	if out.TTLSeconds <= 0 {
		if fallback.TTLSeconds > 0 {
			out.TTLSeconds = fallback.TTLSeconds
		} else {
			out.TTLSeconds = 86400
		}
	}
	if out.IdleTimeoutSeconds < 0 {
		out.IdleTimeoutSeconds = 0
	}
	out.CookieName = strings.TrimSpace(out.CookieName)
	if out.CookieName == "" {
		if fallback.CookieName != "" {
			out.CookieName = fallback.CookieName
		} else {
			out.CookieName = "_fd_" + realmID + "_session"
		}
	}
	out.CookiePath = strings.TrimSpace(out.CookiePath)
	if out.CookiePath == "" {
		if fallback.CookiePath != "" {
			out.CookiePath = fallback.CookiePath
		} else {
			out.CookiePath = "/"
		}
	} else if !strings.HasPrefix(out.CookiePath, "/") {
		out.CookiePath = "/" + out.CookiePath
	}
	return out
}

func toAuthkitPasswordPolicy(p domainid.PasswordPolicy) password.Policy {
	return password.Policy{
		MinLength:           p.MinLength,
		RequireUppercase:    p.RequireUppercase,
		RequireLowercase:    p.RequireLowercase,
		RequireDigit:        p.RequireDigit,
		RequireSpecial:      p.RequireSpecial,
		MaxFailedAttempts:   p.MaxFailedAttempts,
		LockDurationMinutes: p.LockDurationMinutes,
	}
}
