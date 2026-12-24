package kv

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/memory"
)

const policyVersionSuffix = "meta/policy_version"

// Store adapts any versioned Backend to the full 12-port store.Store contract.
// Each IAM entity is stored under "<prefix><collection>/<id>" so backends can
// apply native Watch notifications and atomic optimistic commits.
type Store struct {
	backend Backend
	prefix  string
	mu      sync.Mutex
}

var _ store.Store = (*Store)(nil)

// Option configures a kv.Store.
type Option func(*Store)

// WithPrefix overrides the KV key prefix (default "iam/").
func WithPrefix(prefix string) Option {
	return func(s *Store) {
		p := strings.TrimSpace(prefix)
		if p != "" {
			if !strings.HasSuffix(p, "/") {
				p += "/"
			}
			s.prefix = p
		}
	}
}

// NewStore wraps backend as a full 12-port store.Store.
func NewStore(backend Backend, opts ...Option) *Store {
	s := &Store{backend: backend, prefix: "iam/"}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func (s *Store) Close() error { return nil }

func (s *Store) revKey() string { return s.prefix + policyVersionSuffix }

// WatchRevisions emits the latest stored revision if newer than afterRevision,
// then streams subsequent bumps. Resume after closure with the last revision
// received. Backend versions are separate watch cursors.
func (s *Store) WatchRevisions(ctx context.Context, afterRevision int64) (<-chan int64, error) {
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

type loadedState struct {
	mem      *memory.Store
	versions map[string]int64
	rev      int64
}

func decodeRevision(value []byte) (int64, error) {
	if len(value) != 8 || int64(binary.BigEndian.Uint64(value)) <= 0 {
		return 0, errors.New("kv: invalid policy revision")
	}
	return int64(binary.BigEndian.Uint64(value)), nil
}

func (s *Store) load(ctx context.Context) (*loadedState, error) {
	entries, err := s.backend.List(ctx, s.prefix)
	if err != nil {
		return nil, err
	}
	records := make(map[string][]byte, len(entries))
	versions := make(map[string]int64, len(entries))
	var rev int64 = 1
	for _, e := range entries {
		versions[e.Key] = e.Version
		rel := strings.TrimPrefix(e.Key, s.prefix)
		if rel == policyVersionSuffix {
			rev, err = decodeRevision(e.Value)
			if err != nil {
				return nil, err
			}
			continue
		}
		records[rel] = e.Value
	}
	mem := memory.New()
	if err := mem.ImportRecords(records, rev); err != nil {
		return nil, err
	}
	return &loadedState{mem: mem, versions: versions, rev: rev}, nil
}

func (s *Store) readOp(ctx context.Context, fn func(store.Store) error) error {
	l, err := s.load(ctx)
	if err != nil {
		return err
	}
	return fn(l.mem)
}

func (s *Store) writeOp(ctx context.Context, fn func(store.Store) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	base, err := s.load(ctx)
	if err != nil {
		return err
	}
	// Diff only records owned by the codec. Unknown keys under the prefix
	// (including nested namespaces) must never be interpreted as deletions.
	before, _, err := base.mem.ExportRecords()
	if err != nil {
		return err
	}
	if err := fn(base.mem); err != nil {
		return err
	}
	after, rev, err := base.mem.ExportRecords()
	if err != nil {
		return err
	}
	if rev < base.rev {
		return errors.New("kv: policy revision decreased")
	}
	changes := make(map[string][]byte)
	for k := range before {
		if _, ok := after[k]; !ok {
			changes[s.prefix+k] = nil
		}
	}
	for k, value := range after {
		key := s.prefix + k
		if base.versions[key] == 0 || !bytes.Equal(before[k], value) {
			changes[key] = value
		}
	}
	if rev != base.rev {
		changes[s.revKey()] = binary.BigEndian.AppendUint64(nil, uint64(rev))
	}
	return s.backend.CommitCAS(ctx, s.prefix, base.versions, changes)
}

func (s *Store) WithTx(ctx context.Context, fn func(store.Store) error) error {
	return s.writeOp(ctx, func(m store.Store) error {
		return m.WithTx(ctx, fn)
	})
}

func (s *Store) WithSnapshot(ctx context.Context, fn func(store.Store) error) error {
	return s.readOp(ctx, func(m store.Store) error {
		return m.WithSnapshot(ctx, fn)
	})
}

func (s *Store) WithPolicyTx(ctx context.Context, fn func(store.Store) error) (int64, error) {
	var rev int64
	err := s.writeOp(ctx, func(m store.Store) error {
		var err error
		rev, err = m.WithPolicyTx(ctx, fn)
		return err
	})
	if err != nil {
		return 0, err
	}
	return rev, nil
}

func (s *Store) WithPolicyFence(ctx context.Context, fn func(store.Store) error) (int64, error) {
	var rev int64
	err := s.writeOp(ctx, func(m store.Store) error {
		var err error
		rev, err = m.WithPolicyFence(ctx, fn)
		return err
	})
	if err != nil {
		return 0, err
	}
	return rev, nil
}

func (s *Store) readRevision(ctx context.Context) (revision, cursor int64, err error) {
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

// --- Delegated 12-port methods ---

func (s *Store) CreateRealm(ctx context.Context, r domainid.Realm) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.CreateRealm(ctx, r) })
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
	return s.writeOp(ctx, func(m store.Store) error { return m.UpdateRealm(ctx, r) })
}
func (s *Store) DeleteRealm(ctx context.Context, id string) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.DeleteRealm(ctx, id) })
}

func (s *Store) CreateClient(ctx context.Context, c domainid.Client) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.CreateClient(ctx, c) })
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
	return s.writeOp(ctx, func(m store.Store) error { return m.UpdateClient(ctx, c) })
}
func (s *Store) DeleteClient(ctx context.Context, realmID, id string) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.DeleteClient(ctx, realmID, id) })
}
func (s *Store) CreateOAuthAuthCode(ctx context.Context, c domainid.OAuthAuthCode) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.CreateOAuthAuthCode(ctx, c) })
}
func (s *Store) ConsumeOAuthAuthCode(ctx context.Context, h string, now time.Time) (out domainid.OAuthAuthCode, err error) {
	err = s.writeOp(ctx, func(m store.Store) error { out, err = m.ConsumeOAuthAuthCode(ctx, h, now); return err })
	return
}
func (s *Store) CreateOAuthAccessToken(ctx context.Context, t domainid.OAuthAccessToken) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.CreateOAuthAccessToken(ctx, t) })
}
func (s *Store) GetOAuthAccessToken(ctx context.Context, h string) (out domainid.OAuthAccessToken, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetOAuthAccessToken(ctx, h); return err })
	return
}
func (s *Store) RevokeOAuthAccessToken(ctx context.Context, h string) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.RevokeOAuthAccessToken(ctx, h) })
}

func (s *Store) UpsertIdentityProvider(ctx context.Context, p domainid.IdentityProvider) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.UpsertIdentityProvider(ctx, p) })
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
	return s.writeOp(ctx, func(m store.Store) error { return m.DeleteIdentityProvider(ctx, realmID, id) })
}
func (s *Store) UpsertExternalIdentity(ctx context.Context, ext domainid.ExternalIdentity) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.UpsertExternalIdentity(ctx, ext) })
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
	return s.writeOp(ctx, func(m store.Store) error { return m.DeleteExternalIdentity(ctx, r, accountID, p, i, sub) })
}

func (s *Store) CreateAccount(ctx context.Context, a domainid.Account) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.CreateAccount(ctx, a) })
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
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.LockAccountForLogin(ctx, r, id); return err })
	return
}
func (s *Store) PageAccounts(ctx context.Context, f store.AccountFilter) (out domain.Page[domainid.Account], err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.PageAccounts(ctx, f); return err })
	return
}
func (s *Store) UpdateAccount(ctx context.Context, a domainid.Account) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.UpdateAccount(ctx, a) })
}
func (s *Store) SetAccountLastLogin(ctx context.Context, r, id string, at time.Time, ip, method string) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.SetAccountLastLogin(ctx, r, id, at, ip, method) })
}
func (s *Store) SetAccountLoginAttempts(ctx context.Context, r, id string, fail int, fa, lu *time.Time) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.SetAccountLoginAttempts(ctx, r, id, fail, fa, lu) })
}
func (s *Store) DeleteAccount(ctx context.Context, r, id string) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.DeleteAccount(ctx, r, id) })
}
func (s *Store) PutPasswordReset(ctx context.Context, reset domainid.PasswordReset) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.PutPasswordReset(ctx, reset) })
}
func (s *Store) ConsumePasswordReset(ctx context.Context, r, h string, now time.Time) (out string, err error) {
	err = s.writeOp(ctx, func(m store.Store) error { out, err = m.ConsumePasswordReset(ctx, r, h, now); return err })
	return
}
func (s *Store) DeletePasswordResets(ctx context.Context, r, a string) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.DeletePasswordResets(ctx, r, a) })
}
func (s *Store) CreateGroup(ctx context.Context, g domainid.Group) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.CreateGroup(ctx, g) })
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
	return s.writeOp(ctx, func(m store.Store) error { return m.UpdateGroup(ctx, g) })
}
func (s *Store) DeleteGroup(ctx context.Context, r, id string) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.DeleteGroup(ctx, r, id) })
}
func (s *Store) AddGroupMember(ctx context.Context, r, g, a string) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.AddGroupMember(ctx, r, g, a) })
}
func (s *Store) RemoveGroupMember(ctx context.Context, r, g, a string) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.RemoveGroupMember(ctx, r, g, a) })
}
func (s *Store) ListGroupMemberIDs(ctx context.Context, r, g string) (out []string, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.ListGroupMemberIDs(ctx, r, g); return err })
	return
}

func (s *Store) CreateCredential(ctx context.Context, c domainid.Credential) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.CreateCredential(ctx, c) })
}
func (s *Store) UpsertCredential(ctx context.Context, c domainid.Credential) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.UpsertCredential(ctx, c) })
}
func (s *Store) GetCredential(ctx context.Context, r, id string) (out domainid.Credential, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetCredential(ctx, r, id); return err })
	return
}
func (s *Store) GetCredentialBySecretHash(ctx context.Context, t, h string) (out domainid.Credential, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetCredentialBySecretHash(ctx, t, h); return err })
	return
}
func (s *Store) ListCredentials(ctx context.Context, r, a, t string) (out []domainid.Credential, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.ListCredentials(ctx, r, a, t); return err })
	return
}
func (s *Store) UpdateCredential(ctx context.Context, c domainid.Credential) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.UpdateCredential(ctx, c) })
}
func (s *Store) TouchCredentialUsage(ctx context.Context, id string, at, cutoff time.Time) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.TouchCredentialUsage(ctx, id, at, cutoff) })
}
func (s *Store) RevokeCredential(ctx context.Context, r, id string) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.RevokeCredential(ctx, r, id) })
}
func (s *Store) DeleteCredential(ctx context.Context, r, id string) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.DeleteCredential(ctx, r, id) })
}

func (s *Store) CreateSession(ctx context.Context, sess domainid.Session) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.CreateSession(ctx, sess) })
}
func (s *Store) GetSession(ctx context.Context, r, id string) (out domainid.Session, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetSession(ctx, r, id); return err })
	return
}
func (s *Store) GetSessionByTokenHash(ctx context.Context, h string) (out domainid.Session, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.GetSessionByTokenHash(ctx, h); return err })
	return
}
func (s *Store) ListAccountSessions(ctx context.Context, r, a string) (out []domainid.Session, err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.ListAccountSessions(ctx, r, a); return err })
	return
}
func (s *Store) TouchSession(ctx context.Context, id string, at, cutoff time.Time) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.TouchSession(ctx, id, at, cutoff) })
}
func (s *Store) RevokeSession(ctx context.Context, r, id string) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.RevokeSession(ctx, r, id) })
}
func (s *Store) RevokeAllAccountSessions(ctx context.Context, r, a string) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.RevokeAllAccountSessions(ctx, r, a) })
}
func (s *Store) PruneExpiredSessions(ctx context.Context, before time.Time) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.PruneExpiredSessions(ctx, before) })
}

func (s *Store) RevokeAccountAuthTokens(ctx context.Context, r, a string) (out int64, err error) {
	err = s.writeOp(ctx, func(m store.Store) error { out, err = m.RevokeAccountAuthTokens(ctx, r, a); return err })
	return
}
func (s *Store) PruneExpiredAuthTokens(ctx context.Context, before time.Time) (out int64, err error) {
	err = s.writeOp(ctx, func(m store.Store) error { out, err = m.PruneExpiredAuthTokens(ctx, before); return err })
	return
}

func (s *Store) CreateInvitation(ctx context.Context, inv domainid.Invitation) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.CreateInvitation(ctx, inv) })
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
	return s.writeOp(ctx, func(m store.Store) error { return m.ConsumeInvitation(ctx, inv, now) })
}
func (s *Store) RevokeInvitation(ctx context.Context, inv domainid.Invitation, now time.Time) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.RevokeInvitation(ctx, inv, now) })
}
func (s *Store) RevokePendingAccountInvitations(ctx context.Context, r, a, e string, now time.Time) (out int64, err error) {
	err = s.writeOp(ctx, func(m store.Store) error { out, err = m.RevokePendingAccountInvitations(ctx, r, a, e, now); return err })
	return
}
func (s *Store) PruneExpiredInvitations(ctx context.Context, before time.Time) (out int64, err error) {
	err = s.writeOp(ctx, func(m store.Store) error { out, err = m.PruneExpiredInvitations(ctx, before); return err })
	return
}

func (s *Store) CreateScopeNode(ctx context.Context, n authz.ScopeNode) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.CreateScopeNode(ctx, n) })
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
	return s.writeOp(ctx, func(m store.Store) error { return m.UpdateScopeNode(ctx, n) })
}
func (s *Store) MoveScopeSubtree(ctx context.Context, nodeID, newParentID string) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.MoveScopeSubtree(ctx, nodeID, newParentID) })
}
func (s *Store) SoftDeleteScopeNode(ctx context.Context, id string) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.SoftDeleteScopeNode(ctx, id) })
}
func (s *Store) RestoreScopeNode(ctx context.Context, id string) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.RestoreScopeNode(ctx, id) })
}
func (s *Store) PurgeScopeNode(ctx context.Context, id string) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.PurgeScopeNode(ctx, id) })
}

func (s *Store) UpsertRole(ctx context.Context, r authz.PolicyRole) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.UpsertRole(ctx, r) })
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
	return s.writeOp(ctx, func(m store.Store) error { return m.DeleteRole(ctx, id) })
}
func (s *Store) CreateBinding(ctx context.Context, b authz.PolicyBinding) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.CreateBinding(ctx, b) })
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
	return s.writeOp(ctx, func(m store.Store) error { return m.DeleteBinding(ctx, id) })
}
func (s *Store) CreateGrant(ctx context.Context, g authz.ResourceGrant) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.CreateGrant(ctx, g) })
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
	return s.writeOp(ctx, func(m store.Store) error { return m.DeleteGrant(ctx, id) })
}

func (s *Store) AppendAudit(ctx context.Context, ev domainaudit.Event) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.AppendAudit(ctx, ev) })
}
func (s *Store) PageAudits(ctx context.Context, f domainaudit.Filter) (out domain.Page[domainaudit.Event], err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.PageAudits(ctx, f); return err })
	return
}
func (s *Store) PruneAudits(ctx context.Context, before time.Time) (out int64, err error) {
	err = s.writeOp(ctx, func(m store.Store) error { out, err = m.PruneAudits(ctx, before); return err })
	return
}
func (s *Store) AppendLoginEvent(ctx context.Context, ev domainaudit.LoginEvent) error {
	return s.writeOp(ctx, func(m store.Store) error { return m.AppendLoginEvent(ctx, ev) })
}
func (s *Store) PageLoginEvents(ctx context.Context, f store.LoginEventFilter) (out domain.Page[domainaudit.LoginEvent], err error) {
	err = s.readOp(ctx, func(m store.Store) error { out, err = m.PageLoginEvents(ctx, f); return err })
	return
}
func (s *Store) PruneLoginEvents(ctx context.Context, before time.Time) (out int64, err error) {
	err = s.writeOp(ctx, func(m store.Store) error { out, err = m.PruneLoginEvents(ctx, before); return err })
	return
}
