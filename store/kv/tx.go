package kv

import (
	"context"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/internal/memstate"
)

// kvTx executes 12-port operations inside an in-flight kv.Store transaction or read-only snapshot.
type kvTx struct {
	st         *memstate.State
	readOnly   bool
	fenceDirty *bool
	fenceBase  int64
	hasFence   bool
	onChange   memstate.ChangeHook
}

var _ store.Store = (*kvTx)(nil)

func (t *kvTx) Close() error { return nil }

func (t *kvTx) PolicySnapshotBaseVersion() int64 {
	if t.hasFence && t.fenceDirty != nil && !*t.fenceDirty {
		return t.fenceBase
	}
	return 0
}

func (t *kvTx) markDirty() {
	if t.fenceDirty != nil {
		*t.fenceDirty = true
	}
}

func (t *kvTx) writeCheck(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if t.readOnly {
		return store.ErrReadOnlySnapshot
	}
	return nil
}

type bufferedChange struct {
	col     string
	key     string
	deleted bool
}

func (t *kvTx) WithTx(ctx context.Context, fn func(store.Store) error) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	draft := t.st.CloneShallow()
	var buf []bufferedChange
	hook := func(col, key string, deleted bool) {
		buf = append(buf, bufferedChange{col: col, key: key, deleted: deleted})
	}
	draft.SetChangeHook(hook)
	child := &kvTx{
		st:         draft,
		fenceDirty: t.fenceDirty,
		fenceBase:  t.fenceBase,
		hasFence:   t.hasFence,
		onChange:   hook,
	}
	if err := fn(child); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	draft.SetChangeHook(t.onChange)
	*t.st = *draft
	if t.onChange != nil {
		for _, ev := range buf {
			t.onChange(ev.col, ev.key, ev.deleted)
		}
	}
	return nil
}

func (t *kvTx) WithSnapshot(ctx context.Context, fn func(store.Store) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(&kvTx{st: t.st, readOnly: true})
}

func (t *kvTx) WithPolicyTx(ctx context.Context, fn func(store.Store) error) (int64, error) {
	if err := t.writeCheck(ctx); err != nil {
		return 0, err
	}
	err := t.WithTx(ctx, func(tx store.Store) error {
		child := tx.(*kvTx)
		child.st.PolicyVersion++
		child.markDirty()
		return fn(child)
	})
	if err != nil {
		return 0, err
	}
	return t.st.PolicyVersion, nil
}

func (t *kvTx) WithPolicyFence(ctx context.Context, fn func(store.Store) error) (int64, error) {
	return t.WithPolicyTx(ctx, fn)
}

func (t *kvTx) PolicyVersion(ctx context.Context) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return t.st.PolicyVersion, nil
}

func (t *kvTx) BumpPolicyVersion(ctx context.Context) (int64, error) {
	return t.WithPolicyTx(ctx, func(store.Store) error { return nil })
}

// --- RealmStore ---

func (t *kvTx) CreateRealm(ctx context.Context, r domainid.Realm) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	if err := t.st.CreateRealm(r); err != nil {
		return err
	}
	t.markDirty()
	return nil
}
func (t *kvTx) GetRealm(ctx context.Context, id string) (domainid.Realm, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Realm{}, err
	}
	return t.st.GetRealm(id)
}
func (t *kvTx) ListRealms(ctx context.Context) ([]domainid.Realm, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return t.st.ListRealms(), nil
}
func (t *kvTx) UpdateRealm(ctx context.Context, r domainid.Realm) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	if err := t.st.UpdateRealm(r); err != nil {
		return err
	}
	t.markDirty()
	return nil
}
func (t *kvTx) DeleteRealm(ctx context.Context, id string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	if err := t.st.DeleteRealm(id); err != nil {
		return err
	}
	t.markDirty()
	return nil
}

// --- ClientStore ---

func (t *kvTx) CreateClient(ctx context.Context, c domainid.Client) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.CreateClient(c)
}
func (t *kvTx) GetClient(ctx context.Context, realmID, id string) (domainid.Client, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Client{}, err
	}
	return t.st.GetClient(realmID, id)
}
func (t *kvTx) GetClientBySPIFFEURI(ctx context.Context, uri string) (domainid.Client, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Client{}, err
	}
	return t.st.GetClientBySPIFFEURI(uri)
}
func (t *kvTx) ListClients(ctx context.Context, realmID string) ([]domainid.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return t.st.ListClients(realmID), nil
}
func (t *kvTx) UpdateClient(ctx context.Context, c domainid.Client) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.UpdateClient(c)
}
func (t *kvTx) DeleteClient(ctx context.Context, realmID, id string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.DeleteClient(realmID, id)
}

// --- IdPStore ---

func (t *kvTx) UpsertIdentityProvider(ctx context.Context, p domainid.IdentityProvider) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.UpsertIdentityProvider(p)
}
func (t *kvTx) GetIdentityProvider(ctx context.Context, realmID, id string) (domainid.IdentityProvider, error) {
	if err := ctx.Err(); err != nil {
		return domainid.IdentityProvider{}, err
	}
	return t.st.GetIdentityProvider(realmID, id)
}
func (t *kvTx) ListIdentityProviders(ctx context.Context, realmID string) ([]domainid.IdentityProvider, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return t.st.ListIdentityProviders(realmID), nil
}
func (t *kvTx) DeleteIdentityProvider(ctx context.Context, realmID, id string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.DeleteIdentityProvider(realmID, id)
}
func (t *kvTx) UpsertExternalIdentity(ctx context.Context, ext domainid.ExternalIdentity) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.UpsertExternalIdentity(ext)
}
func (t *kvTx) GetExternalIdentity(ctx context.Context, r, p, i, sub string) (domainid.ExternalIdentity, error) {
	if err := ctx.Err(); err != nil {
		return domainid.ExternalIdentity{}, err
	}
	return t.st.GetExternalIdentity(r, p, i, sub)
}
func (t *kvTx) ListExternalIdentitiesByAccount(ctx context.Context, r, accountID string) ([]domainid.ExternalIdentity, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return t.st.ListExternalIdentitiesByAccount(r, accountID), nil
}
func (t *kvTx) DeleteExternalIdentity(ctx context.Context, r, accountID, p, i, sub string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.DeleteExternalIdentity(r, accountID, p, i, sub)
}

// --- DirectoryStore ---

func (t *kvTx) CreateAccount(ctx context.Context, a domainid.Account) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.CreateAccount(a)
}
func (t *kvTx) GetAccount(ctx context.Context, realmID, id string) (domainid.Account, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Account{}, err
	}
	return t.st.GetAccount(realmID, id)
}
func (t *kvTx) GetAccountByID(ctx context.Context, id string) (domainid.Account, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Account{}, err
	}
	return t.st.GetAccountByID(id)
}
func (t *kvTx) GetAccountByEmail(ctx context.Context, r, e string) (domainid.Account, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Account{}, err
	}
	return t.st.GetAccountByEmail(r, e)
}
func (t *kvTx) GetAccountByUsername(ctx context.Context, r, u string) (domainid.Account, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Account{}, err
	}
	return t.st.GetAccountByUsername(r, u)
}
func (t *kvTx) LockAccountForLogin(ctx context.Context, r, id string) (domainid.Account, error) {
	if err := t.writeCheck(ctx); err != nil {
		return domainid.Account{}, err
	}
	return t.st.LockAccountForLogin(r, id)
}
func (t *kvTx) PageAccounts(ctx context.Context, f store.AccountFilter) (domain.Page[domainid.Account], error) {
	if err := ctx.Err(); err != nil {
		return domain.Page[domainid.Account]{}, err
	}
	return t.st.PageAccounts(f), nil
}
func (t *kvTx) UpdateAccount(ctx context.Context, a domainid.Account) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.UpdateAccount(a)
}
func (t *kvTx) SetAccountLastLogin(ctx context.Context, r, id string, at time.Time, ip, method string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.SetAccountLastLogin(r, id, at, ip, method)
}
func (t *kvTx) SetAccountLoginAttempts(ctx context.Context, r, id string, fail int, fa, lu *time.Time) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.SetAccountLoginAttempts(r, id, fail, fa, lu)
}
func (t *kvTx) DeleteAccount(ctx context.Context, r, id string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	if err := t.st.DeleteAccount(r, id); err != nil {
		return err
	}
	t.markDirty()
	return nil
}
func (t *kvTx) CreateGroup(ctx context.Context, g domainid.Group) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	if err := t.st.CreateGroup(g); err != nil {
		return err
	}
	t.markDirty()
	return nil
}
func (t *kvTx) GetGroup(ctx context.Context, r, id string) (domainid.Group, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Group{}, err
	}
	return t.st.GetGroup(r, id)
}
func (t *kvTx) ListGroups(ctx context.Context, f store.GroupFilter) ([]domainid.Group, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return t.st.ListGroups(f), nil
}
func (t *kvTx) UpdateGroup(ctx context.Context, g domainid.Group) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	if err := t.st.UpdateGroup(g); err != nil {
		return err
	}
	t.markDirty()
	return nil
}
func (t *kvTx) DeleteGroup(ctx context.Context, r, id string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	if err := t.st.DeleteGroup(r, id); err != nil {
		return err
	}
	t.markDirty()
	return nil
}
func (t *kvTx) AddGroupMember(ctx context.Context, r, g, a string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	if err := t.st.AddGroupMember(r, g, a); err != nil {
		return err
	}
	t.markDirty()
	return nil
}
func (t *kvTx) RemoveGroupMember(ctx context.Context, r, g, a string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	if err := t.st.RemoveGroupMember(r, g, a); err != nil {
		return err
	}
	t.markDirty()
	return nil
}
func (t *kvTx) ListGroupMemberIDs(ctx context.Context, r, g string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return t.st.ListGroupMemberIDs(r, g)
}

// --- CredentialStore ---

func (t *kvTx) CreateCredential(ctx context.Context, c domainid.Credential) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.CreateCredential(c)
}
func (t *kvTx) UpsertCredential(ctx context.Context, c domainid.Credential) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.UpsertCredential(c)
}
func (t *kvTx) GetCredential(ctx context.Context, r, id string) (domainid.Credential, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Credential{}, err
	}
	return t.st.GetCredential(r, id)
}
func (t *kvTx) GetCredentialBySecretHash(ctx context.Context, ct domainid.CredentialType, h string) (domainid.Credential, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Credential{}, err
	}
	return t.st.GetCredentialBySecretHash(ct, h)
}
func (t *kvTx) ListCredentials(ctx context.Context, r, a string, ct domainid.CredentialType) ([]domainid.Credential, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return t.st.ListCredentials(r, a, ct), nil
}
func (t *kvTx) UpdateCredential(ctx context.Context, c domainid.Credential) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.UpdateCredential(c)
}
func (t *kvTx) TouchCredentialUsage(ctx context.Context, id string, at, cutoff time.Time) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	t.st.TouchCredentialUsage(id, at, cutoff)
	return nil
}
func (t *kvTx) RevokeCredential(ctx context.Context, r, id string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.RevokeCredential(r, id)
}
func (t *kvTx) DeleteCredential(ctx context.Context, r, id string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.DeleteCredential(r, id)
}

// --- SessionStore ---

func (t *kvTx) CreateSession(ctx context.Context, sess domainid.Session) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.CreateSession(sess)
}
func (t *kvTx) GetSession(ctx context.Context, r, id string) (domainid.Session, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Session{}, err
	}
	return t.st.GetSession(r, id)
}
func (t *kvTx) GetSessionByTokenHash(ctx context.Context, h string) (domainid.Session, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Session{}, err
	}
	return t.st.GetSessionByTokenHash(h)
}
func (t *kvTx) ListAccountSessions(ctx context.Context, r, a string) ([]domainid.Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return t.st.ListAccountSessions(r, a), nil
}
func (t *kvTx) TouchSession(ctx context.Context, id string, at, cutoff time.Time) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	t.st.TouchSession(id, at, cutoff)
	return nil
}
func (t *kvTx) RevokeSession(ctx context.Context, r, id string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.RevokeSession(r, id)
}
func (t *kvTx) RevokeAllAccountSessions(ctx context.Context, r, a string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	t.st.RevokeAllAccountSessions(r, a)
	return nil
}
func (t *kvTx) PruneExpiredSessions(ctx context.Context, before time.Time) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	t.st.PruneExpiredSessions(before)
	return nil
}

// --- AuthTokenStore ---

func (t *kvTx) PutPasswordReset(ctx context.Context, reset domainid.PasswordReset) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.PutPasswordReset(reset)
}
func (t *kvTx) ConsumePasswordReset(ctx context.Context, r, h string, now time.Time) (string, error) {
	if err := t.writeCheck(ctx); err != nil {
		return "", err
	}
	return t.st.ConsumePasswordReset(r, h, now)
}
func (t *kvTx) DeletePasswordResets(ctx context.Context, r, a string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	t.st.DeletePasswordResets(r, a)
	return nil
}
func (t *kvTx) CreateOAuthAuthCode(ctx context.Context, c domainid.OAuthAuthCode) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.CreateOAuthAuthCode(c)
}
func (t *kvTx) ConsumeOAuthAuthCode(ctx context.Context, h string, now time.Time) (domainid.OAuthAuthCode, error) {
	if err := t.writeCheck(ctx); err != nil {
		return domainid.OAuthAuthCode{}, err
	}
	return t.st.ConsumeOAuthAuthCode(h, now)
}
func (t *kvTx) CreateOAuthAccessToken(ctx context.Context, tok domainid.OAuthAccessToken) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.CreateOAuthAccessToken(tok)
}
func (t *kvTx) GetOAuthAccessToken(ctx context.Context, h string) (domainid.OAuthAccessToken, error) {
	if err := ctx.Err(); err != nil {
		return domainid.OAuthAccessToken{}, err
	}
	return t.st.GetOAuthAccessToken(h)
}
func (t *kvTx) RevokeOAuthAccessToken(ctx context.Context, h string) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.RevokeOAuthAccessToken(h)
}
func (t *kvTx) RevokeAccountAuthTokens(ctx context.Context, r, a string) (int64, error) {
	if err := t.writeCheck(ctx); err != nil {
		return 0, err
	}
	return t.st.RevokeAccountAuthTokens(r, a), nil
}
func (t *kvTx) PruneExpiredAuthTokens(ctx context.Context, before time.Time) (int64, error) {
	if err := t.writeCheck(ctx); err != nil {
		return 0, err
	}
	return t.st.PruneExpiredAuthTokens(before), nil
}

// --- InvitationStore ---

func (t *kvTx) CreateInvitation(ctx context.Context, inv domainid.Invitation) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.CreateInvitation(inv)
}
func (t *kvTx) GetInvitation(ctx context.Context, r, id string) (domainid.Invitation, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Invitation{}, err
	}
	return t.st.GetInvitation(r, id)
}
func (t *kvTx) GetInvitationByTokenHash(ctx context.Context, h string) (domainid.Invitation, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Invitation{}, err
	}
	return t.st.GetInvitationByTokenHash(h)
}
func (t *kvTx) PageInvitations(ctx context.Context, f store.InvitationFilter, now time.Time) (domain.Page[domainid.Invitation], error) {
	if err := ctx.Err(); err != nil {
		return domain.Page[domainid.Invitation]{}, err
	}
	return t.st.PageInvitations(f, now), nil
}
func (t *kvTx) ConsumeInvitation(ctx context.Context, inv domainid.Invitation, now time.Time) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.ConsumeInvitation(inv, now)
}
func (t *kvTx) RevokeInvitation(ctx context.Context, inv domainid.Invitation, now time.Time) error {
	if err := t.writeCheck(ctx); err != nil {
		return err
	}
	return t.st.RevokeInvitation(inv, now)
}
func (t *kvTx) RevokePendingAccountInvitations(ctx context.Context, r, a, e string, now time.Time) (int64, error) {
	if err := t.writeCheck(ctx); err != nil {
		return 0, err
	}
	return t.st.RevokePendingAccountInvitations(r, a, e, now), nil
}
func (t *kvTx) PruneExpiredInvitations(ctx context.Context, before time.Time) (int64, error) {
	if err := t.writeCheck(ctx); err != nil {
		return 0, err
	}
	return t.st.PruneExpiredInvitations(before), nil
}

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
	t.st.UpsertRole(r)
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
func (t *kvTx) PageBindings(ctx context.Context, f store.BindingFilter) (domain.Page[authz.PolicyBinding], error) {
	if err := ctx.Err(); err != nil {
		return domain.Page[authz.PolicyBinding]{}, err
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
func (t *kvTx) PageGrants(ctx context.Context, f store.GrantFilter) (domain.Page[authz.ResourceGrant], error) {
	if err := ctx.Err(); err != nil {
		return domain.Page[authz.ResourceGrant]{}, err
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
func (t *kvTx) PageAudits(ctx context.Context, f store.AuditEventFilter) (domain.Page[domainaudit.Event], error) {
	if err := ctx.Err(); err != nil {
		return domain.Page[domainaudit.Event]{}, err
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
func (t *kvTx) PageLoginEvents(ctx context.Context, f store.LoginEventFilter) (domain.Page[domainaudit.LoginEvent], error) {
	if err := ctx.Err(); err != nil {
		return domain.Page[domainaudit.LoginEvent]{}, err
	}
	return t.st.PageLoginEvents(f), nil
}
func (t *kvTx) PruneLoginEvents(ctx context.Context, before time.Time) (int64, error) {
	if err := t.writeCheck(ctx); err != nil {
		return 0, err
	}
	return t.st.PruneLoginEvents(before), nil
}
