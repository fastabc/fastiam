package iam

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/scope"
	storage "github.com/fastabc/fastiam/store"
)

const (
	GrantClientCredentials = "client_credentials"
	machineTokenTTL        = 10 * time.Minute
)

func machinePermissions(raw string, allowed []string) ([]string, error) {
	items := strings.Fields(raw)
	if len(items) == 0 && allowed != nil {
		items = allowed
	}
	if len(items) == 0 || len(items) > 8 {
		return nil, ErrInvalidScope
	}
	out := make([]string, 0, len(items))
	for _, p := range items {
		if !oauthScopePattern.MatchString(p) || slices.Contains(out, p) || (allowed != nil && !slices.Contains(allowed, p)) {
			return nil, ErrInvalidScope
		}
		out = append(out, p)
	}
	slices.Sort(out)
	return out, nil
}

// IsClientCredentialsToken identifies tokens issued for client_credentials grants.
func (s *AuthService) IsClientCredentialsToken(raw string) bool {
	return strings.HasPrefix(raw, s.tokenPolicy.MachineTokenPrefix)
}

func machineRealmEnabled(r domainid.Realm) bool {
	return r.ID != "" && r.ID != domainid.SystemRealmID && !r.System && r.Enabled && r.AuthPolicy.ClientCredentialsEnabled
}

func validateClientCredentialsBinding(ctx context.Context, st storage.Store, realm domainid.Realm, c domainid.Client, resolver ClientGrantResolver, now time.Time) error {
	if !machineRealmEnabled(realm) {
		return fmt.Errorf("%w: client_credentials is disabled for this realm", ErrInvalidClient)
	}
	grant := c.ClientCredentials
	if grant == nil {
		return fmt.Errorf("%w: missing client_credentials grant", ErrInvalidClient)
	}
	if resolver != nil {
		allowed, err := resolver(ctx, c, grant.Audience)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidClient, err)
		}
		if len(allowed) == 0 {
			return fmt.Errorf("%w: client_credentials grant disabled by host policy", ErrInvalidClient)
		}
		if _, err := machinePermissions(strings.Join(grant.Permissions, " "), allowed); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidClient, err)
		}
	} else {
		if _, err := machinePermissions(strings.Join(grant.Permissions, " "), nil); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidClient, err)
		}
	}
	if grant.ScopeID != "" {
		targetNode, err := st.GetScopeNode(ctx, grant.ScopeID)
		if errors.Is(err, domain.ErrNotFound) || (err == nil && targetNode.DeletedAt != nil) {
			return fmt.Errorf("%w: client_credentials scope_id does not exist or is deleted", ErrInvalidClient)
		}
		if err != nil {
			return err
		}
		realmRoot, err := st.GetScopeNode(ctx, realm.RootScopeID)
		if err != nil {
			return err
		}
		if !scope.IsWithinSubtree(targetNode.Path, realmRoot.Path) {
			return fmt.Errorf("%w: client_credentials scope_id lies outside realm root subtree", ErrInvalidClient)
		}
	}
	account, err := st.GetAccount(ctx, realm.ID, grant.ServiceAccountID)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if account.Kind != domainid.AccountKindService || accountAvailable(account, now.UTC()) != nil {
		return fmt.Errorf("%w: client_credentials requires an active same-realm service account", ErrInvalidClient)
	}
	return nil
}

func (s *OIDCServer) takeMachineLimit(ctx context.Context, key string, limit int) error {
	if s.auth.limiter == nil {
		return nil
	}
	ok, _, err := s.auth.limiter.Take(ctx, key, limit, time.Minute)
	if err != nil {
		return err
	}
	if !ok {
		return ErrRateLimited
	}
	return nil
}

// ExchangeClientCredentials issues a short-lived audience-bound opaque token for a confidential service client.
func (s *OIDCServer) ExchangeClientCredentials(ctx context.Context, realmID, clientID, secret, scope, audience string) (OIDCTokenResponse, error) {
	if realmID == domainid.SystemRealmID {
		return OIDCTokenResponse{}, ErrUnsupportedGrantType
	}
	if ip := cmp.Or(domain.RequestMetaFrom(ctx).IP, "unknown"); s.auth.limiter != nil {
		if err := s.takeMachineLimit(ctx, "oidc:machine:issue:ip:"+ip, 60); err != nil {
			return OIDCTokenResponse{}, err
		}
	}
	// Perform client lookup, host grant resolver callback, and per-client rate limiting
	// outside the audit write transaction so external callbacks cannot prolong DB locks.
	preRm, err := s.auth.realms.Get(ctx, realmID)
	if errors.Is(err, domain.ErrNotFound) || (err == nil && !machineRealmEnabled(preRm)) {
		return OIDCTokenResponse{}, ErrUnsupportedGrantType
	}
	if err != nil {
		return OIDCTokenResponse{}, err
	}
	preClient, err := s.auth.store.GetClient(ctx, preRm.ID, clientID)
	if errors.Is(err, domain.ErrNotFound) {
		return OIDCTokenResponse{}, ErrInvalidClientSecret
	}
	if err != nil {
		return OIDCTokenResponse{}, err
	}
	preGrant := preClient.ClientCredentials
	if !preClient.Enabled || preClient.Kind != domainid.ClientKindService || preClient.Public || preGrant == nil ||
		!s.auth.clients.VerifySecret(preClient, secret) {
		return OIDCTokenResponse{}, ErrInvalidClientSecret
	}
	if audience != "" && preGrant.Audience != "" && preGrant.Audience != audience {
		return OIDCTokenResponse{}, ErrInvalidGrant
	}
	effAud := cmp.Or(audience, preGrant.Audience)
	allowed := preGrant.Permissions
	if s.auth.clientGrants != nil {
		hostAllowed, err := s.auth.clientGrants(ctx, preClient, effAud)
		if err != nil || len(hostAllowed) == 0 {
			return OIDCTokenResponse{}, ErrUnsupportedGrantType
		}
		allowed = hostAllowed
	}
	perm, err := machinePermissions(scope, preGrant.Permissions)
	if err != nil {
		return OIDCTokenResponse{}, err
	}
	if _, err := machinePermissions(strings.Join(perm, " "), allowed); err != nil {
		return OIDCTokenResponse{}, err
	}
	if err := s.takeMachineLimit(ctx, "oidc:machine:issue:"+preRm.ID+":"+preClient.ID, 30); err != nil {
		return OIDCTokenResponse{}, err
	}
	var out OIDCTokenResponse
	err = s.auth.withAuditTx(ctx, func(st storage.Store) error {
		rm, err := st.GetRealm(ctx, realmID)
		if errors.Is(err, domain.ErrNotFound) || (err == nil && !machineRealmEnabled(rm)) {
			return ErrUnsupportedGrantType
		}
		if err != nil {
			return err
		}
		c, err := st.GetClient(ctx, rm.ID, clientID)
		if errors.Is(err, domain.ErrNotFound) {
			return ErrInvalidClientSecret
		}
		if err != nil {
			return err
		}
		grant := c.ClientCredentials
		if !c.Enabled || c.Kind != domainid.ClientKindService || c.Public || grant == nil ||
			c.Revision != preClient.Revision || !s.auth.clients.VerifySecret(c, secret) {
			return ErrInvalidClientSecret
		}
		if audience != "" && grant.Audience != "" && grant.Audience != audience {
			return ErrInvalidGrant
		}
		if _, err := machinePermissions(strings.Join(perm, " "), grant.Permissions); err != nil {
			return err
		}
		account, err := st.GetAccount(ctx, rm.ID, grant.ServiceAccountID)
		now := s.auth.now().UTC()
		if errors.Is(err, domain.ErrNotFound) {
			return ErrInvalidGrant
		}
		if err != nil {
			return err
		}
		if account.Kind != domainid.AccountKindService || accountAvailable(account, now) != nil {
			return ErrInvalidGrant
		}
		raw, tokenHash, err := s.auth.tokens.Issue(s.auth.tokenPolicy.MachinePrefix(rm.ID), s.auth.tokenPolicy.MachineDomain(rm.ID))
		if err != nil {
			return err
		}
		scopeStr := strings.Join(perm, " ")
		res := domainid.OAuthResource{
			Audience:   effAud,
			ScopeID:    cmp.Or(grant.ScopeID, rm.RootScopeID),
			Attributes: maps.Clone(grant.Attributes),
			VerifiedAt: now,
		}
		tok := domainid.OAuthAccessToken{
			TokenHash: tokenHash, RealmID: rm.ID, ClientID: c.ID, AccountID: account.ID,
			Scope: scopeStr, ClientRevision: c.Revision, Audience: &res, CreatedAt: now, ExpiresAt: now.Add(machineTokenTTL),
		}
		if err := st.CreateOAuthAccessToken(ctx, tok); err != nil {
			return err
		}
		if err := s.auth.audit.RecordOnTx(ctx, st, domainaudit.Input{
			RealmID: rm.ID, ActorID: account.ID, ScopeID: res.ScopeID,
			ActorName: account.DisplayName, ResourceType: "client", ResourceID: c.ID,
			Source: "identity", Action: domainaudit.ActionClientCredentialsIssue,
			Detail: map[string]any{"client_id": c.ID, "actor_kind": account.Kind, "audience": effAud},
		}); err != nil {
			return err
		}
		out = OIDCTokenResponse{AccessToken: raw, TokenType: "Bearer", ExpiresIn: int(machineTokenTTL / time.Second), Scope: scopeStr, AccountID: account.ID}
		return nil
	})
	if err != nil {
		return OIDCTokenResponse{}, err
	}
	return out, nil
}

// AuthenticateClientCredentials verifies a machine bearer token for audience.
func (s *OIDCServer) AuthenticateClientCredentials(ctx context.Context, realmID, raw, audience string) (domainid.Principal, error) {
	ref, err := s.auth.tokens.Hash(s.auth.tokenPolicy.MachinePrefix(realmID), s.auth.tokenPolicy.MachineDomain(realmID), raw)
	if err != nil {
		return domainid.Principal{}, ErrInvalidAccessToken
	}
	var actor domainid.Principal
	err = s.auth.store.WithSnapshot(ctx, func(st storage.Store) error {
		actor, err = s.auth.verifyMachineCredential(ctx, st, realmID, ref, audience)
		return err
	})
	if err != nil {
		return domainid.Principal{}, err
	}
	if err := s.takeMachineLimit(ctx, "oidc:machine:use:"+realmID+":"+actor.ClientID, 240); err != nil {
		return domainid.Principal{}, err
	}
	return actor, nil
}

func (s *AuthService) verifyMachineCredential(ctx context.Context, st storage.Store, realmID, ref, audience string) (domainid.Principal, error) {
	invalid := func() (domainid.Principal, error) { return domainid.Principal{}, ErrInvalidAccessToken }
	rm, err := st.GetRealm(ctx, realmID)
	if err != nil || !machineRealmEnabled(rm) {
		return invalid()
	}
	t, err := st.GetOAuthAccessToken(ctx, ref)
	if err != nil || t.RealmID != rm.ID || t.RevokedAt != nil || t.Audience == nil ||
		!s.now().UTC().Before(t.ExpiresAt) {
		return invalid()
	}
	if audience != "" && t.Audience.Audience != "" && t.Audience.Audience != audience {
		return invalid()
	}
	c, err := st.GetClient(ctx, rm.ID, t.ClientID)
	if err != nil || !c.Enabled || c.Public || c.Kind != domainid.ClientKindService || c.SecretHash == "" ||
		c.Revision != t.ClientRevision || c.ClientCredentials == nil ||
		c.ClientCredentials.ServiceAccountID != t.AccountID || len(c.ClientCredentials.Permissions) == 0 {
		return invalid()
	}
	perm, err := machinePermissions(t.Scope, c.ClientCredentials.Permissions)
	if err != nil || t.Scope != strings.Join(perm, " ") {
		return invalid()
	}
	if s.clientGrants != nil {
		allowed, err := s.clientGrants(ctx, c, cmp.Or(audience, t.Audience.Audience))
		if err != nil || len(allowed) == 0 {
			return invalid()
		}
		perm = slices.DeleteFunc(perm, func(p string) bool { return !slices.Contains(allowed, p) })
		if len(perm) == 0 {
			return invalid()
		}
	}
	acc, err := st.GetAccount(ctx, rm.ID, t.AccountID)
	if err != nil || acc.Kind != domainid.AccountKindService || accountAvailable(acc, s.now().UTC()) != nil {
		return invalid()
	}
	return domainid.Principal{
		Kind: acc.Kind, RealmID: acc.RealmID, AccountID: acc.ID, DisplayName: acc.DisplayName, Username: acc.Username, Email: acc.Email, ClientID: c.ID,
		CredentialKind: domainid.AuthenticatedClientCredentials, CredentialID: ref,
		Ceiling: &domainid.CredentialCeiling{OwnerID: acc.ID, ScopeID: cmp.Or(t.Audience.ScopeID, rm.RootScopeID), Permissions: perm, ExactScope: true},
	}, nil
}
