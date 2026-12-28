package kv

import (
	"context"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
)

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
