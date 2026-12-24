package kv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/internal/memstate"
)

const (
	// DefaultPrefix is the default KV namespace prefix when none is configured.
	DefaultPrefix = "iam/"
	// MaxPrefixBytes caps the normalized KV prefix length in bytes.
	MaxPrefixBytes = 128
)

// ValidatePrefix validates and normalizes a KV namespace prefix (default "iam/").
// It rejects leading '/', "..", "//", whitespace, control characters, and values exceeding 128 bytes.
func ValidatePrefix(raw string) (string, error) {
	if raw == "" {
		return DefaultPrefix, nil
	}
	if strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("%w: kv prefix cannot have leading or trailing whitespace", domain.ErrInvalid)
	}
	if strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("%w: kv prefix cannot start with '/'", domain.ErrInvalid)
	}
	if strings.Contains(raw, "//") {
		return "", fmt.Errorf("%w: kv prefix cannot contain '//'", domain.ErrInvalid)
	}
	for _, r := range raw {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", fmt.Errorf("%w: kv prefix contains invalid whitespace or control character", domain.ErrInvalid)
		}
	}
	for _, seg := range strings.Split(strings.TrimSuffix(raw, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: kv prefix contains invalid path segment %q", domain.ErrInvalid, seg)
		}
	}
	p := raw
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	if len(p) > MaxPrefixBytes {
		return "", fmt.Errorf("%w: kv prefix exceeds %d bytes", domain.ErrInvalid, MaxPrefixBytes)
	}
	return p, nil
}

// Store adapts any versioned Backend to the full 12-port store.Store contract
// using a Watch-synchronized local read mirror, O(1) hot-path indexed access,
// and minimal key-set CAS commits.
type Store struct {
	backend Backend
	prefix  string
	initErr error

	writeMu sync.Mutex

	mirrorMu       sync.Mutex
	mirror         *memstate.State
	mirrorVersions map[string]int64
	mirrorWatch    <-chan WatchEvent
	mirrorCancel   context.CancelFunc
	mirrorSynced   bool
	closed         bool
}

var _ store.Store = (*Store)(nil)

// Option configures a kv.Store.
type Option func(*Store)

// WithPrefix overrides the KV key prefix (default "iam/").
func WithPrefix(prefix string) Option {
	return func(s *Store) {
		p, err := ValidatePrefix(prefix)
		if err != nil {
			s.initErr = err
			return
		}
		s.prefix = p
	}
}

// Open validates backend and options and returns a ready kv.Store.
func Open(backend Backend, opts ...Option) (*Store, error) {
	if backend == nil {
		return nil, fmt.Errorf("%w: kv backend is required", domain.ErrInvalid)
	}
	s := &Store{backend: backend, prefix: DefaultPrefix}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if s.initErr != nil {
		return nil, s.initErr
	}
	return s, nil
}

// NewStore wraps backend as a full 12-port store.Store.
// Prefer Open when handling untrusted prefixes so validation errors are returned upfront.
func NewStore(backend Backend, opts ...Option) *Store {
	s := &Store{backend: backend, prefix: DefaultPrefix}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if backend == nil && s.initErr == nil {
		s.initErr = fmt.Errorf("%w: kv backend is required", domain.ErrInvalid)
	}
	return s
}

// Prefix returns the validated KV namespace prefix (always ending with '/').
func (s *Store) Prefix() string { return s.prefix }

// Close cancels the mirror Watch stream cleanly.
func (s *Store) Close() error {
	s.mirrorMu.Lock()
	s.closed = true
	cancel := s.mirrorCancel
	s.mirrorCancel = nil
	s.mirrorWatch = nil
	s.mirrorSynced = false
	s.mirrorMu.Unlock()
	if cancel != nil {
		cancel()
	}
	return nil
}

func (s *Store) revKey() string { return s.prefix + policyVersionSuffix }

// WatchRevisions emits the latest stored revision if newer than afterRevision,
// then streams subsequent bumps. Resume after closure with the last revision
// received. Backend versions are separate watch cursors.
func (s *Store) WatchRevisions(ctx context.Context, afterRevision int64) (<-chan int64, error) {
	if s.initErr != nil {
		return nil, s.initErr
	}
	_, cursor, err := s.readRevision(ctx)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	rawCh, err := s.backend.Watch(ctx, s.revKey(), cursor)
	if err != nil {
		cancel()
		return nil, err
	}
	// A bump can leave the backend's bounded history between Get and Watch.
	// Read again after subscribing and deduplicate queued events below.
	current, _, err := s.readRevision(ctx)
	if err != nil {
		cancel()
		return nil, err
	}
	out := make(chan int64, 16)
	if current > afterRevision && current > 0 {
		out <- current
		afterRevision = current
	}
	go func() {
		defer close(out)
		defer cancel()
		for ev := range rawCh {
			if ev.Kind != EventPut || ev.Entry.Key != s.revKey() {
				continue
			}
			rev, err := decodeRevision(ev.Entry.Value)
			if err != nil {
				return
			}
			if rev <= afterRevision {
				continue
			}
			select {
			case out <- rev:
				afterRevision = rev
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, nil
}

// syncMirror returns a frozen consistent *memstate.State and a snapshot of owned KV versions.
// While the Watch stream stays healthy, syncMirror drains buffered Watch events in O(1)
// without calling backend.List. If the Watch stream closes (compaction/overflow), it
// performs a single List resync and re-establishes Watch.
func (s *Store) syncMirror(ctx context.Context) (*memstate.State, map[string]int64, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if s.initErr != nil {
		return nil, nil, s.initErr
	}

	s.mirrorMu.Lock()
	defer s.mirrorMu.Unlock()

	if s.mirrorSynced && s.mirrorWatch != nil {
		if err := s.drainWatchLocked(); err != nil {
			s.resetMirrorLocked()
			return nil, nil, err
		}
		if s.mirrorSynced {
			return s.mirror, maps.Clone(s.mirrorVersions), nil
		}
	}

	return s.fullResyncLocked(ctx)
}

func (s *Store) resetMirrorLocked() {
	if s.mirrorCancel != nil {
		s.mirrorCancel()
		s.mirrorCancel = nil
	}
	s.mirrorWatch = nil
	s.mirrorSynced = false
}

func (s *Store) drainWatchLocked() error {
	var working *memstate.State
	for {
		select {
		case ev, ok := <-s.mirrorWatch:
			if !ok {
				s.resetMirrorLocked()
				return nil
			}
			if !strings.HasPrefix(ev.Entry.Key, s.prefix) {
				continue
			}
			rel := strings.TrimPrefix(ev.Entry.Key, s.prefix)
			if !isOwnedRelKey(rel) {
				continue
			}
			if working == nil {
				working = s.mirror.CloneShallow()
			}
			deleted := ev.Kind == EventDelete
			if err := applyKVRecord(working, rel, ev.Entry.Value, deleted); err != nil {
				return err
			}
			if deleted {
				delete(s.mirrorVersions, ev.Entry.Key)
			} else {
				s.mirrorVersions[ev.Entry.Key] = ev.Entry.Version
			}
		default:
			if working != nil {
				working.Freeze()
				s.mirror = working
			}
			return nil
		}
	}
}

func (s *Store) fullResyncLocked(ctx context.Context) (*memstate.State, map[string]int64, error) {
	s.resetMirrorLocked()
	entries, err := s.backend.List(ctx, s.prefix)
	if err != nil {
		return nil, nil, err
	}

	next := memstate.New()
	hasExplicitScopes := false
	for _, e := range entries {
		rel := strings.TrimPrefix(e.Key, s.prefix)
		if isOwnedRelKey(rel) && strings.HasPrefix(rel, "scopes/") {
			hasExplicitScopes = true
			break
		}
	}
	if hasExplicitScopes {
		next.Scopes = make(map[string]authz.ScopeNode)
		next.ScopeDeletedEpoch = make(map[string]int64)
	}

	versions := make(map[string]int64, len(entries))
	var maxVer int64
	sort.Slice(entries, func(i, j int) bool { return entries[i].Key < entries[j].Key })
	for _, e := range entries {
		if e.Version > maxVer {
			maxVer = e.Version
		}
		rel := strings.TrimPrefix(e.Key, s.prefix)
		if !isOwnedRelKey(rel) {
			continue
		}
		versions[e.Key] = e.Version
		if err := applyKVRecord(next, rel, e.Value, false); err != nil {
			return nil, nil, err
		}
	}
	next.Freeze()

	if !s.closed {
		wctx, cancel := context.WithCancel(context.Background())
		ch, err := s.backend.Watch(wctx, s.prefix, maxVer)
		if err != nil {
			cancel()
			return nil, nil, err
		}
		s.mirror = next
		s.mirrorVersions = versions
		s.mirrorWatch = ch
		s.mirrorCancel = cancel
		s.mirrorSynced = true
		// Drain any concurrent events committed between List and Watch.
		if err := s.drainWatchLocked(); err != nil {
			s.resetMirrorLocked()
			return nil, nil, err
		}
		return s.mirror, maps.Clone(s.mirrorVersions), nil
	}
	return next, versions, nil
}

func (s *Store) readOp(ctx context.Context, fn func(store.Store) error) error {
	snap, _, err := s.syncMirror(ctx)
	if err != nil {
		return err
	}
	return fn(&kvTx{st: snap, readOnly: true})
}

func (s *Store) writeOp(ctx context.Context, policyMode int, fn func(store.Store) error) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if s.initErr != nil {
		return 0, s.initErr
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	baseState, baseVersions, err := s.syncMirror(ctx)
	if err != nil {
		return 0, err
	}

	draft := baseState.CloneShallow()
	dirty := make(map[string]bool)
	hook := func(col, key string, deleted bool) {
		dirty[col+"/"+key] = deleted
	}
	draft.SetChangeHook(hook)

	var (
		fenceDirty bool
		txStore    *kvTx
		rev        int64
	)
	switch policyMode {
	case 1: // WithPolicyTx
		base := draft.PolicyVersion
		draft.PolicyVersion++
		rev = draft.PolicyVersion
		txStore = &kvTx{st: draft, fenceDirty: &fenceDirty, fenceBase: base, hasFence: true, onChange: hook}
	case 2: // WithPolicyFence
		base := draft.PolicyVersion
		txStore = &kvTx{st: draft, fenceDirty: &fenceDirty, fenceBase: base, hasFence: true, onChange: hook}
	default: // WithTx / single write
		txStore = &kvTx{st: draft, onChange: hook}
	}

	if err := fn(txStore); err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if policyMode == 2 && fenceDirty {
		draft.PolicyVersion++
		rev = draft.PolicyVersion
	}
	if draft.PolicyVersion < baseState.PolicyVersion {
		return 0, errors.New("kv: policy revision decreased")
	}

	changes := make(map[string][]byte, len(dirty)+1)
	expected := make(map[string]int64, len(dirty)+1)
	for relKey := range dirty {
		fullKey := s.prefix + relKey
		expected[fullKey] = baseVersions[fullKey]
		raw, exists, err := encodeDirtyKey(draft, relKey)
		if err != nil {
			return 0, err
		}
		if exists {
			changes[fullKey] = raw
		} else if baseVersions[fullKey] != 0 {
			changes[fullKey] = nil
		} else {
			// Created and deleted within the same tx: nothing to commit.
			delete(expected, fullKey)
		}
	}
	if policyMode != 0 || draft.PolicyVersion != baseState.PolicyVersion {
		if policyMode == 1 || draft.PolicyVersion != baseState.PolicyVersion || len(changes) > 0 {
			expected[s.revKey()] = baseVersions[s.revKey()]
		}
		if draft.PolicyVersion != baseState.PolicyVersion {
			changes[s.revKey()] = encodeRevision(draft.PolicyVersion)
		}
	}
	if len(changes) == 0 {
		return rev, nil
	}
	if err := s.backend.CommitCAS(ctx, s.prefix, expected, changes); err != nil {
		return 0, err
	}
	// Drain our own committed Watch events immediately so the local mirror is fresh.
	s.mirrorMu.Lock()
	if s.mirrorSynced && s.mirrorWatch != nil {
		_ = s.drainWatchLocked()
	}
	s.mirrorMu.Unlock()
	return rev, nil
}

func (s *Store) WithTx(ctx context.Context, fn func(store.Store) error) error {
	_, err := s.writeOp(ctx, 0, fn)
	return err
}

func (s *Store) WithSnapshot(ctx context.Context, fn func(store.Store) error) error {
	return s.readOp(ctx, fn)
}

func (s *Store) WithPolicyTx(ctx context.Context, fn func(store.Store) error) (int64, error) {
	return s.writeOp(ctx, 1, fn)
}

func (s *Store) WithPolicyFence(ctx context.Context, fn func(store.Store) error) (int64, error) {
	return s.writeOp(ctx, 2, fn)
}

func (s *Store) readRevision(ctx context.Context) (revision, cursor int64, err error) {
	if s.initErr != nil {
		return 0, 0, s.initErr
	}
	e, err := s.backend.Get(ctx, s.revKey())
	if errors.Is(err, domain.ErrNotFound) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	revision, err = decodeRevision(e.Value)
	return revision, e.Version, err
}

func (s *Store) PolicyVersion(ctx context.Context) (int64, error) {
	rev, _, err := s.readRevision(ctx)
	if err == nil && rev == 0 {
		return 1, nil
	}
	return rev, err
}

func (s *Store) BumpPolicyVersion(ctx context.Context) (int64, error) {
	return s.WithPolicyTx(ctx, func(store.Store) error { return nil })
}

// --- O(1) Hot-Path Indexed Operations (zero full-prefix List, zero audit unmarshal) ---

func (s *Store) GetSessionByTokenHash(ctx context.Context, tokenHash string) (domainid.Session, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Session{}, err
	}
	if s.initErr != nil {
		return domainid.Session{}, s.initErr
	}
	if tokenHash == "" {
		return domainid.Session{}, domain.ErrNotFound
	}
	idxEntry, err := s.backend.Get(ctx, s.prefix+"idx/session_token/"+tokenHash)
	if errors.Is(err, domain.ErrNotFound) {
		return domainid.Session{}, domain.ErrNotFound
	}
	if err != nil {
		return domainid.Session{}, err
	}
	sessEntry, err := s.backend.Get(ctx, s.prefix+"sessions/"+string(idxEntry.Value))
	if errors.Is(err, domain.ErrNotFound) {
		return domainid.Session{}, domain.ErrNotFound
	}
	if err != nil {
		return domainid.Session{}, err
	}
	sess, err := decodeSession(sessEntry.Value)
	if err != nil {
		return domainid.Session{}, err
	}
	if sess.TokenHash != tokenHash {
		return domainid.Session{}, domain.ErrNotFound
	}
	return sess.Clone(), nil
}

func (s *Store) GetCredentialBySecretHash(ctx context.Context, credType domainid.CredentialType, secretHash string) (domainid.Credential, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Credential{}, err
	}
	if s.initErr != nil {
		return domainid.Credential{}, s.initErr
	}
	if (credType != domainid.CredentialTypePAT && credType != domainid.CredentialTypeServiceKey) || secretHash == "" {
		return domainid.Credential{}, domain.ErrNotFound
	}
	idxEntry, err := s.backend.Get(ctx, s.prefix+"idx/cred_hash/"+string(credType)+"/"+secretHash)
	if errors.Is(err, domain.ErrNotFound) {
		return domainid.Credential{}, domain.ErrNotFound
	}
	if err != nil {
		return domainid.Credential{}, err
	}
	credEntry, err := s.backend.Get(ctx, s.prefix+"credentials/"+string(idxEntry.Value))
	if errors.Is(err, domain.ErrNotFound) {
		return domainid.Credential{}, domain.ErrNotFound
	}
	if err != nil {
		return domainid.Credential{}, err
	}
	cred, err := decodeCredential(credEntry.Value)
	if err != nil {
		return domainid.Credential{}, err
	}
	if cred.Type != credType || cred.SecretHash != secretHash {
		return domainid.Credential{}, domain.ErrNotFound
	}
	return cred.Clone(), nil
}

func (s *Store) TouchSession(ctx context.Context, id string, at, cutoff time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.initErr != nil {
		return s.initErr
	}
	if id == "" {
		return nil
	}
	key := s.prefix + "sessions/" + id
	entry, err := s.backend.Get(ctx, key)
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	sess, err := decodeSession(entry.Value)
	if err != nil {
		return err
	}
	if sess.RevokedAt != nil || !at.Before(sess.ExpiresAt) {
		return nil
	}
	if sess.LastSeenAt != nil && !sess.LastSeenAt.Before(cutoff) {
		return nil
	}
	ts := at.UTC()
	sess.LastSeenAt = &ts
	raw, err := encodeSession(sess)
	if err != nil {
		return err
	}
	err = s.backend.CommitCAS(ctx, s.prefix, map[string]int64{key: entry.Version}, map[string][]byte{key: raw})
	if errors.Is(err, domain.ErrConflict) {
		// Concurrent touch or revoke won; touching activity is best-effort.
		return nil
	}
	return err
}

func (s *Store) AppendAudit(ctx context.Context, ev domainaudit.Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.initErr != nil {
		return s.initErr
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC()
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	key := s.prefix + "audits/" + ev.ID
	return s.backend.CommitCAS(ctx, s.prefix, map[string]int64{key: 0}, map[string][]byte{key: raw})
}

func (s *Store) AppendLoginEvent(ctx context.Context, ev domainaudit.LoginEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.initErr != nil {
		return s.initErr
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC()
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	key := s.prefix + "login_events/" + ev.ID
	return s.backend.CommitCAS(ctx, s.prefix, map[string]int64{key: 0}, map[string][]byte{key: raw})
}

// --- Delegated 12-port methods ---

func (s *Store) CreateRealm(ctx context.Context, r domainid.Realm) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.CreateRealm(ctx, r) })
	return err
}
func (s *Store) GetRealm(ctx context.Context, id string) (out domainid.Realm, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetRealm(ctx, id); return err })
	return
}
func (s *Store) ListRealms(ctx context.Context) (out []domainid.Realm, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.ListRealms(ctx); return err })
	return
}
func (s *Store) UpdateRealm(ctx context.Context, r domainid.Realm) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.UpdateRealm(ctx, r) })
	return err
}
func (s *Store) DeleteRealm(ctx context.Context, id string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.DeleteRealm(ctx, id) })
	return err
}

func (s *Store) CreateClient(ctx context.Context, c domainid.Client) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.CreateClient(ctx, c) })
	return err
}
func (s *Store) GetClient(ctx context.Context, realmID, id string) (out domainid.Client, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetClient(ctx, realmID, id); return err })
	return
}
func (s *Store) GetClientBySPIFFEURI(ctx context.Context, uri string) (out domainid.Client, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetClientBySPIFFEURI(ctx, uri); return err })
	return
}
func (s *Store) ListClients(ctx context.Context, realmID string) (out []domainid.Client, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.ListClients(ctx, realmID); return err })
	return
}
func (s *Store) UpdateClient(ctx context.Context, c domainid.Client) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.UpdateClient(ctx, c) })
	return err
}
func (s *Store) DeleteClient(ctx context.Context, realmID, id string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.DeleteClient(ctx, realmID, id) })
	return err
}

func (s *Store) CreateOAuthAuthCode(ctx context.Context, c domainid.OAuthAuthCode) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.CreateOAuthAuthCode(ctx, c) })
	return err
}
func (s *Store) ConsumeOAuthAuthCode(ctx context.Context, h string, now time.Time) (out domainid.OAuthAuthCode, err error) {
	_, err = s.writeOp(ctx, 0, func(m store.Store) error { out, err = m.ConsumeOAuthAuthCode(ctx, h, now); return err })
	return
}
func (s *Store) CreateOAuthAccessToken(ctx context.Context, t domainid.OAuthAccessToken) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.CreateOAuthAccessToken(ctx, t) })
	return err
}
func (s *Store) GetOAuthAccessToken(ctx context.Context, h string) (out domainid.OAuthAccessToken, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetOAuthAccessToken(ctx, h); return err })
	return
}
func (s *Store) RevokeOAuthAccessToken(ctx context.Context, h string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.RevokeOAuthAccessToken(ctx, h) })
	return err
}

func (s *Store) UpsertIdentityProvider(ctx context.Context, p domainid.IdentityProvider) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.UpsertIdentityProvider(ctx, p) })
	return err
}
func (s *Store) GetIdentityProvider(ctx context.Context, realmID, id string) (out domainid.IdentityProvider, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetIdentityProvider(ctx, realmID, id); return err })
	return
}
func (s *Store) ListIdentityProviders(ctx context.Context, realmID string) (out []domainid.IdentityProvider, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.ListIdentityProviders(ctx, realmID); return err })
	return
}
func (s *Store) DeleteIdentityProvider(ctx context.Context, realmID, id string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.DeleteIdentityProvider(ctx, realmID, id) })
	return err
}
func (s *Store) UpsertExternalIdentity(ctx context.Context, ext domainid.ExternalIdentity) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.UpsertExternalIdentity(ctx, ext) })
	return err
}
func (s *Store) GetExternalIdentity(ctx context.Context, r, p, i, sub string) (out domainid.ExternalIdentity, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetExternalIdentity(ctx, r, p, i, sub); return err })
	return
}
func (s *Store) ListExternalIdentitiesByAccount(ctx context.Context, r, accountID string) (out []domainid.ExternalIdentity, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.ListExternalIdentitiesByAccount(ctx, r, accountID); return err })
	return
}
func (s *Store) DeleteExternalIdentity(ctx context.Context, r, accountID, p, i, sub string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.DeleteExternalIdentity(ctx, r, accountID, p, i, sub) })
	return err
}

func (s *Store) CreateAccount(ctx context.Context, a domainid.Account) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.CreateAccount(ctx, a) })
	return err
}
func (s *Store) GetAccount(ctx context.Context, realmID, id string) (out domainid.Account, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetAccount(ctx, realmID, id); return err })
	return
}
func (s *Store) GetAccountByID(ctx context.Context, id string) (out domainid.Account, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetAccountByID(ctx, id); return err })
	return
}
func (s *Store) GetAccountByEmail(ctx context.Context, r, e string) (out domainid.Account, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetAccountByEmail(ctx, r, e); return err })
	return
}
func (s *Store) GetAccountByUsername(ctx context.Context, r, u string) (out domainid.Account, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetAccountByUsername(ctx, r, u); return err })
	return
}
func (s *Store) LockAccountForLogin(ctx context.Context, r, id string) (out domainid.Account, err error) {
	err = s.readOp(ctx, func(m store.Store) error {
		// Top-level LockAccountForLogin runs outside WithSnapshot; delegate directly to mirror.
		out, err = m.(*kvTx).st.LockAccountForLogin(r, id)
		return err
	})
	return
}
func (s *Store) PageAccounts(ctx context.Context, f store.AccountFilter) (out domain.Page[domainid.Account], err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.PageAccounts(ctx, f); return err })
	return
}
func (s *Store) UpdateAccount(ctx context.Context, a domainid.Account) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.UpdateAccount(ctx, a) })
	return err
}
func (s *Store) SetAccountLastLogin(ctx context.Context, r, id string, at time.Time, ip, method string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.SetAccountLastLogin(ctx, r, id, at, ip, method) })
	return err
}
func (s *Store) SetAccountLoginAttempts(ctx context.Context, r, id string, fail int, fa, lu *time.Time) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.SetAccountLoginAttempts(ctx, r, id, fail, fa, lu) })
	return err
}
func (s *Store) DeleteAccount(ctx context.Context, r, id string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.DeleteAccount(ctx, r, id) })
	return err
}
func (s *Store) PutPasswordReset(ctx context.Context, reset domainid.PasswordReset) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.PutPasswordReset(ctx, reset) })
	return err
}
func (s *Store) ConsumePasswordReset(ctx context.Context, r, h string, now time.Time) (out string, err error) {
	_, err = s.writeOp(ctx, 0, func(m store.Store) error { out, err = m.ConsumePasswordReset(ctx, r, h, now); return err })
	return
}
func (s *Store) DeletePasswordResets(ctx context.Context, r, a string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.DeletePasswordResets(ctx, r, a) })
	return err
}
func (s *Store) CreateGroup(ctx context.Context, g domainid.Group) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.CreateGroup(ctx, g) })
	return err
}
func (s *Store) GetGroup(ctx context.Context, r, id string) (out domainid.Group, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetGroup(ctx, r, id); return err })
	return
}
func (s *Store) ListGroups(ctx context.Context, f store.GroupFilter) (out []domainid.Group, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.ListGroups(ctx, f); return err })
	return
}
func (s *Store) UpdateGroup(ctx context.Context, g domainid.Group) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.UpdateGroup(ctx, g) })
	return err
}
func (s *Store) DeleteGroup(ctx context.Context, r, id string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.DeleteGroup(ctx, r, id) })
	return err
}
func (s *Store) AddGroupMember(ctx context.Context, r, g, a string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.AddGroupMember(ctx, r, g, a) })
	return err
}
func (s *Store) RemoveGroupMember(ctx context.Context, r, g, a string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.RemoveGroupMember(ctx, r, g, a) })
	return err
}
func (s *Store) ListGroupMemberIDs(ctx context.Context, r, g string) (out []string, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.ListGroupMemberIDs(ctx, r, g); return err })
	return
}

func (s *Store) CreateCredential(ctx context.Context, c domainid.Credential) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.CreateCredential(ctx, c) })
	return err
}
func (s *Store) UpsertCredential(ctx context.Context, c domainid.Credential) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.UpsertCredential(ctx, c) })
	return err
}
func (s *Store) GetCredential(ctx context.Context, r, id string) (out domainid.Credential, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetCredential(ctx, r, id); return err })
	return
}
func (s *Store) ListCredentials(ctx context.Context, r, a string, t domainid.CredentialType) (out []domainid.Credential, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.ListCredentials(ctx, r, a, t); return err })
	return
}
func (s *Store) UpdateCredential(ctx context.Context, c domainid.Credential) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.UpdateCredential(ctx, c) })
	return err
}
func (s *Store) TouchCredentialUsage(ctx context.Context, id string, at, cutoff time.Time) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.TouchCredentialUsage(ctx, id, at, cutoff) })
	return err
}
func (s *Store) RevokeCredential(ctx context.Context, r, id string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.RevokeCredential(ctx, r, id) })
	return err
}
func (s *Store) DeleteCredential(ctx context.Context, r, id string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.DeleteCredential(ctx, r, id) })
	return err
}

func (s *Store) CreateSession(ctx context.Context, sess domainid.Session) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.CreateSession(ctx, sess) })
	return err
}
func (s *Store) GetSession(ctx context.Context, r, id string) (out domainid.Session, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetSession(ctx, r, id); return err })
	return
}
func (s *Store) ListAccountSessions(ctx context.Context, r, a string) (out []domainid.Session, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.ListAccountSessions(ctx, r, a); return err })
	return
}
func (s *Store) RevokeSession(ctx context.Context, r, id string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.RevokeSession(ctx, r, id) })
	return err
}
func (s *Store) RevokeAllAccountSessions(ctx context.Context, r, a string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.RevokeAllAccountSessions(ctx, r, a) })
	return err
}
func (s *Store) PruneExpiredSessions(ctx context.Context, before time.Time) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.PruneExpiredSessions(ctx, before) })
	return err
}

func (s *Store) RevokeAccountAuthTokens(ctx context.Context, r, a string) (out int64, err error) {
	_, err = s.writeOp(ctx, 0, func(m store.Store) error { out, err = m.RevokeAccountAuthTokens(ctx, r, a); return err })
	return
}
func (s *Store) PruneExpiredAuthTokens(ctx context.Context, before time.Time) (out int64, err error) {
	_, err = s.writeOp(ctx, 0, func(m store.Store) error { out, err = m.PruneExpiredAuthTokens(ctx, before); return err })
	return
}

func (s *Store) CreateInvitation(ctx context.Context, inv domainid.Invitation) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.CreateInvitation(ctx, inv) })
	return err
}
func (s *Store) GetInvitation(ctx context.Context, r, id string) (out domainid.Invitation, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetInvitation(ctx, r, id); return err })
	return
}
func (s *Store) GetInvitationByTokenHash(ctx context.Context, h string) (out domainid.Invitation, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetInvitationByTokenHash(ctx, h); return err })
	return
}
func (s *Store) PageInvitations(ctx context.Context, f store.InvitationFilter, now time.Time) (out domain.Page[domainid.Invitation], err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.PageInvitations(ctx, f, now); return err })
	return
}
func (s *Store) ConsumeInvitation(ctx context.Context, inv domainid.Invitation, now time.Time) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.ConsumeInvitation(ctx, inv, now) })
	return err
}
func (s *Store) RevokeInvitation(ctx context.Context, inv domainid.Invitation, now time.Time) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.RevokeInvitation(ctx, inv, now) })
	return err
}
func (s *Store) RevokePendingAccountInvitations(ctx context.Context, r, a, e string, now time.Time) (out int64, err error) {
	_, err = s.writeOp(ctx, 0, func(m store.Store) error { out, err = m.RevokePendingAccountInvitations(ctx, r, a, e, now); return err })
	return
}
func (s *Store) PruneExpiredInvitations(ctx context.Context, before time.Time) (out int64, err error) {
	_, err = s.writeOp(ctx, 0, func(m store.Store) error { out, err = m.PruneExpiredInvitations(ctx, before); return err })
	return
}

func (s *Store) CreateScopeNode(ctx context.Context, n authz.ScopeNode) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.CreateScopeNode(ctx, n) })
	return err
}
func (s *Store) GetScopeNode(ctx context.Context, id string) (out authz.ScopeNode, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetScopeNode(ctx, id); return err })
	return
}
func (s *Store) GetScopeNodesByIDs(ctx context.Context, ids []string) (out []authz.ScopeNode, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetScopeNodesByIDs(ctx, ids); return err })
	return
}
func (s *Store) ListScopeNodes(ctx context.Context, f store.ScopeFilter) (out []authz.ScopeNode, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.ListScopeNodes(ctx, f); return err })
	return
}
func (s *Store) UpdateScopeNode(ctx context.Context, n authz.ScopeNode) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.UpdateScopeNode(ctx, n) })
	return err
}
func (s *Store) MoveScopeSubtree(ctx context.Context, nodeID, newParentID string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.MoveScopeSubtree(ctx, nodeID, newParentID) })
	return err
}
func (s *Store) SoftDeleteScopeNode(ctx context.Context, id string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.SoftDeleteScopeNode(ctx, id) })
	return err
}
func (s *Store) RestoreScopeNode(ctx context.Context, id string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.RestoreScopeNode(ctx, id) })
	return err
}
func (s *Store) PurgeScopeNode(ctx context.Context, id string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.PurgeScopeNode(ctx, id) })
	return err
}

func (s *Store) UpsertRole(ctx context.Context, r authz.PolicyRole) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.UpsertRole(ctx, r) })
	return err
}
func (s *Store) GetRole(ctx context.Context, id string) (out authz.PolicyRole, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetRole(ctx, id); return err })
	return
}
func (s *Store) ListRoles(ctx context.Context, f store.RoleFilter) (out []authz.PolicyRole, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.ListRoles(ctx, f); return err })
	return
}
func (s *Store) DeleteRole(ctx context.Context, id string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.DeleteRole(ctx, id) })
	return err
}
func (s *Store) CreateBinding(ctx context.Context, b authz.PolicyBinding) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.CreateBinding(ctx, b) })
	return err
}
func (s *Store) GetBinding(ctx context.Context, id string) (out authz.PolicyBinding, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetBinding(ctx, id); return err })
	return
}
func (s *Store) ListBindingsByScopes(ctx context.Context, r string, ids []string) (out []authz.PolicyBinding, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.ListBindingsByScopes(ctx, r, ids); return err })
	return
}
func (s *Store) ListAllBindings(ctx context.Context) (out []authz.PolicyBinding, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.ListAllBindings(ctx); return err })
	return
}
func (s *Store) PageBindings(ctx context.Context, f store.BindingFilter) (out domain.Page[authz.PolicyBinding], err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.PageBindings(ctx, f); return err })
	return
}
func (s *Store) DeleteBinding(ctx context.Context, id string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.DeleteBinding(ctx, id) })
	return err
}
func (s *Store) CreateGrant(ctx context.Context, g authz.ResourceGrant) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.CreateGrant(ctx, g) })
	return err
}
func (s *Store) GetGrant(ctx context.Context, id string) (out authz.ResourceGrant, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetGrant(ctx, id); return err })
	return
}
func (s *Store) ListGrantsForResource(ctx context.Context, r, sc, rt, rid string) (out []authz.ResourceGrant, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.ListGrantsForResource(ctx, r, sc, rt, rid); return err })
	return
}
func (s *Store) PageGrants(ctx context.Context, f store.GrantFilter) (out domain.Page[authz.ResourceGrant], err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.PageGrants(ctx, f); return err })
	return
}
func (s *Store) DeleteGrant(ctx context.Context, id string) error {
	_, err := s.writeOp(ctx, 0, func(m store.Store) error { return m.DeleteGrant(ctx, id) })
	return err
}

func (s *Store) PageAudits(ctx context.Context, f store.AuditEventFilter) (out domain.Page[domainaudit.Event], err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.PageAudits(ctx, f); return err })
	return
}
func (s *Store) PruneAudits(ctx context.Context, before time.Time) (out int64, err error) {
	_, err = s.writeOp(ctx, 0, func(m store.Store) error { out, err = m.PruneAudits(ctx, before); return err })
	return
}
func (s *Store) PageLoginEvents(ctx context.Context, f store.LoginEventFilter) (out domain.Page[domainaudit.LoginEvent], err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.PageLoginEvents(ctx, f); return err })
	return
}
func (s *Store) PruneLoginEvents(ctx context.Context, before time.Time) (out int64, err error) {
	_, err = s.writeOp(ctx, 0, func(m store.Store) error { out, err = m.PruneLoginEvents(ctx, before); return err })
	return
}

// Unused import guard when slices isn't referenced directly.
var _ = slices.Clone[[]byte]
