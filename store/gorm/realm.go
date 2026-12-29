package gormstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func hasReference(db *gorm.DB, model any, predicate any, args ...any) (bool, error) {
	var hit int
	res := db.Model(model).Select("1").Where(predicate, args...).Limit(1).Find(&hit)
	return res.RowsAffected > 0, res.Error
}

func requireEmptyRealm(db *gorm.DB, id string) error {
	for _, model := range []any{
		&accountModel{}, &groupModel{}, &policyRoleModel{}, &policyBindingModel{}, &resourceGrantModel{},
		&sessionModel{}, &credentialModel{}, &authTokenModel{}, &invitationModel{},
		&clientModel{}, &identityProviderModel{}, &externalIdentityModel{},
	} {
		exists, err := hasReference(db, model, "realm_id = ?", id)
		if err != nil {
			return err
		}
		if exists {
			return store.ErrRealmNotEmpty
		}
	}
	return nil
}

func (s *Store) CreateRealm(ctx context.Context, r domainid.Realm) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	if !s.transaction {
		return s.WithTx(ctx, func(tx store.Store) error { return tx.CreateRealm(ctx, r) })
	}
	db := s.db.WithContext(ctx)
	var existing realmModel
	err := db.Select("id", "retired_at").Take(&existing, "id = ?", r.ID).Error
	if err == nil {
		if existing.RetiredAt != nil {
			return store.ErrRealmRetired
		}
		return domain.ErrConflict
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return s.mapErr(err)
	}
	if r.ID != domainid.SystemRealmID {
		if err := requireEmptyRealm(db, r.ID); err != nil {
			return err
		}
	}
	now := time.Now().UTC()
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	r.UpdatedAt = r.CreatedAt
	m := realmModel{
		ID: r.ID, Name: r.Name, Description: r.Description, System: r.System, Enabled: r.Enabled, RootScopeID: r.RootScopeID,
		BoundaryJSON: mustMarshal(r.Boundary, "[]"), AuthPolicyJSON: mustMarshal(r.AuthPolicy, "{}"),
		SessionPolicyJSON: mustMarshal(r.SessionPolicy, "{}"), MetadataJSON: mustMarshal(r.Metadata, "{}"),
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
	err = s.mapErr(db.Create(&m).Error)
	if err == nil {
		s.markPolicyDirty()
	}
	return err
}

func (s *Store) GetRealm(ctx context.Context, id string) (domainid.Realm, error) {
	var m realmModel
	if err := s.db.WithContext(ctx).Take(&m, "id = ? AND retired_at IS NULL", id).Error; err != nil {
		return domainid.Realm{}, s.mapErr(err)
	}
	return toRealm(m)
}

func (s *Store) ListRealms(ctx context.Context) ([]domainid.Realm, error) {
	var models []realmModel
	if err := s.db.WithContext(ctx).Where("retired_at IS NULL").Order("id ASC").Find(&models).Error; err != nil {
		return nil, err
	}
	out := make([]domainid.Realm, 0, len(models))
	for _, m := range models {
		r, err := toRealm(m)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func (s *Store) UpdateRealm(ctx context.Context, r domainid.Realm) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	r.UpdatedAt = time.Now().UTC()
	res := s.db.WithContext(ctx).Model(&realmModel{}).Where("id = ? AND retired_at IS NULL", r.ID).Updates(map[string]any{
		"name": r.Name, "description": r.Description, "system": r.System, "enabled": r.Enabled, "root_scope_id": r.RootScopeID,
		"boundary_json": mustMarshal(r.Boundary, "[]"), "auth_policy_json": mustMarshal(r.AuthPolicy, "{}"),
		"session_policy_json": mustMarshal(r.SessionPolicy, "{}"), "metadata_json": mustMarshal(r.Metadata, "{}"), "updated_at": r.UpdatedAt,
	})
	err := s.checkAffectedOrExists(ctx, res, &realmModel{}, "id = ? AND retired_at IS NULL", r.ID)
	if err == nil {
		s.markPolicyDirty()
	}
	return err
}

func (s *Store) DeleteRealm(ctx context.Context, id string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	if !s.transaction {
		return s.WithTx(ctx, func(tx store.Store) error { return tx.DeleteRealm(ctx, id) })
	}
	db := s.db.WithContext(ctx)
	var realm realmModel
	if err := s.withRowUpdateLock(db).Select("id", "system").Take(&realm, "id = ? AND retired_at IS NULL", id).Error; err != nil {
		return s.mapErr(err)
	}
	if realm.System || realm.ID == domainid.SystemRealmID {
		return domain.ErrConflict
	}
	now := time.Now().UTC()
	if err := db.Where("realm_id = ? AND expires_at <= ?", realm.ID, now).Delete(&authTokenModel{}).Error; err != nil {
		return err
	}
	if err := requireEmptyRealm(db, realm.ID); err != nil {
		return err
	}
	err := s.checkAffected(db.Model(&realmModel{}).Where("id = ? AND retired_at IS NULL", realm.ID).Updates(map[string]any{
		"name": "", "description": "", "enabled": false, "root_scope_id": "",
		"boundary_json": "[]", "auth_policy_json": "{}", "session_policy_json": "{}", "metadata_json": "{}",
		"retired_at": &now, "updated_at": now,
	}))
	if err == nil {
		s.markPolicyDirty()
	}
	return err
}

// --- ClientStore ---

func (s *Store) CreateClient(ctx context.Context, c domainid.Client) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	c.UpdatedAt = c.CreatedAt
	if c.Revision <= 0 {
		c.Revision = 1
	}
	m := clientModel{
		ID: c.ID, RealmID: c.RealmID, Name: c.Name, Description: c.Description, Kind: string(c.Kind),
		Enabled: c.Enabled, Public: c.Public, RequirePKCE: c.RequirePKCE, SecretHash: c.SecretHash,
		RedirectURIsJSON: mustMarshal(c.RedirectURIs, "[]"), AllowedScopesJSON: mustMarshal(c.AllowedScopes, "[]"),
		WorkloadSPIFFEURI:      nullableString(strings.TrimSpace(c.WorkloadSPIFFEURI)),
		AllowedPermissionsJSON: mustMarshal(c.AllowedPermissions, "[]"), MetadataJSON: mustMarshal(c.Metadata, "{}"),
		Revision: c.Revision, CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt,
	}
	if c.ClientCredentials != nil {
		value := mustMarshal(c.ClientCredentials, "null")
		m.ClientCredentialsJSON = &value
	}
	return s.mapErr(s.db.WithContext(ctx).Create(&m).Error)
}

func (s *Store) GetClient(ctx context.Context, realmID, id string) (domainid.Client, error) {
	var m clientModel
	if err := s.db.WithContext(ctx).Take(&m, "realm_id = ? AND id = ?", realmID, id).Error; err != nil {
		return domainid.Client{}, s.mapErr(err)
	}
	return toClient(m)
}

func (s *Store) GetClientBySPIFFEURI(ctx context.Context, spiffeURI string) (domainid.Client, error) {
	uri := strings.TrimSpace(spiffeURI)
	if uri == "" {
		return domainid.Client{}, domain.ErrNotFound
	}
	var m clientModel
	if err := s.db.WithContext(ctx).Take(&m, "workload_spiffe_uri = ?", uri).Error; err != nil {
		return domainid.Client{}, s.mapErr(err)
	}
	return toClient(m)
}

func (s *Store) ListClients(ctx context.Context, realmID string) ([]domainid.Client, error) {
	q := s.db.WithContext(ctx).Model(&clientModel{})
	if realmID != "" {
		q = q.Where("realm_id = ?", realmID)
	}
	var models []clientModel
	if err := q.Order("id ASC").Find(&models).Error; err != nil {
		return nil, err
	}
	out := make([]domainid.Client, 0, len(models))
	for _, m := range models {
		c, err := toClient(m)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func (s *Store) UpdateClient(ctx context.Context, c domainid.Client) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	var ccJSON *string
	if c.ClientCredentials != nil {
		value := mustMarshal(c.ClientCredentials, "null")
		ccJSON = &value
	}
	res := s.db.WithContext(ctx).Model(&clientModel{}).Where("realm_id = ? AND id = ?", c.RealmID, c.ID).Updates(map[string]any{
		"name": c.Name, "description": c.Description, "kind": string(c.Kind),
		"enabled": c.Enabled, "public": c.Public, "require_pkce": c.RequirePKCE, "secret_hash": c.SecretHash,
		"redirect_uris_json": mustMarshal(c.RedirectURIs, "[]"), "allowed_scopes_json": mustMarshal(c.AllowedScopes, "[]"),
		"workload_spiffe_uri":      nullableString(strings.TrimSpace(c.WorkloadSPIFFEURI)),
		"allowed_permissions_json": mustMarshal(c.AllowedPermissions, "[]"),
		"client_credentials_json":  ccJSON,
		"metadata_json":            mustMarshal(c.Metadata, "{}"),
		"revision":                 gorm.Expr("revision + 1"), "updated_at": time.Now().UTC(),
	})
	return s.checkAffectedOrExists(ctx, res, &clientModel{}, "realm_id = ? AND id = ?", c.RealmID, c.ID)
}

func (s *Store) DeleteClient(ctx context.Context, realmID, id string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	if !s.transaction {
		return s.WithTx(ctx, func(tx store.Store) error { return tx.DeleteClient(ctx, realmID, id) })
	}
	db := s.db.WithContext(ctx)
	if err := s.checkAffected(db.Delete(&clientModel{}, "realm_id = ? AND id = ?", realmID, id)); err != nil {
		return err
	}
	return s.mapErr(db.Where("realm_id = ? AND client_id = ? AND kind IN ?", realmID, id, []string{authTokenKindOAuthCode, authTokenKindOAuthToken}).Delete(&authTokenModel{}).Error)
}

func (s *Store) CreateOAuthAuthCode(ctx context.Context, code domainid.OAuthAuthCode) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	if code.CreatedAt.IsZero() {
		code.CreatedAt = time.Now().UTC()
	}
	payload := oauthAuthCodePayload{
		RedirectURI: code.RedirectURI, Scope: code.Scope, Nonce: code.Nonce,
		CodeChallenge: code.CodeChallenge, CodeChallengeMethod: code.CodeChallengeMethod, ClientRevision: code.ClientRevision,
	}
	m := authTokenModel{
		TokenHash: code.CodeHash, Kind: authTokenKindOAuthCode, RealmID: code.RealmID, AccountID: code.AccountID,
		ClientID: code.ClientID, PayloadJSON: mustMarshal(payload, "{}"), ExpiresAt: code.ExpiresAt, CreatedAt: code.CreatedAt,
	}
	return s.mapErr(s.db.WithContext(ctx).Create(&m).Error)
}

func (s *Store) ConsumeOAuthAuthCode(ctx context.Context, codeHash string, now time.Time) (domainid.OAuthAuthCode, error) {
	if err := s.checkWrite(); err != nil {
		return domainid.OAuthAuthCode{}, err
	}
	var out domainid.OAuthAuthCode
	err := s.runDBTx(ctx, func(db *gorm.DB) error {
		var m authTokenModel
		if err := db.Take(&m, "token_hash = ? AND kind = ? AND expires_at > ?", codeHash, authTokenKindOAuthCode, now).Error; err != nil {
			return s.mapErr(err)
		}
		res := db.Where("token_hash = ? AND kind = ? AND expires_at > ?", codeHash, authTokenKindOAuthCode, now).Delete(&authTokenModel{})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return domain.ErrNotFound
		}
		var payload oauthAuthCodePayload
		if err := unmarshalJSONStrict("auth_tokens.payload_json", m.PayloadJSON, &payload); err != nil {
			return err
		}
		out = domainid.OAuthAuthCode{
			CodeHash: m.TokenHash, RealmID: m.RealmID, ClientID: m.ClientID, AccountID: m.AccountID,
			RedirectURI: payload.RedirectURI, Scope: payload.Scope, Nonce: payload.Nonce,
			CodeChallenge: payload.CodeChallenge, CodeChallengeMethod: payload.CodeChallengeMethod,
			ClientRevision: payload.ClientRevision, ExpiresAt: m.ExpiresAt, CreatedAt: m.CreatedAt,
		}
		return nil
	})
	if err != nil {
		return domainid.OAuthAuthCode{}, err
	}
	return out, nil
}

func (s *Store) CreateOAuthAccessToken(ctx context.Context, tok domainid.OAuthAccessToken) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	if tok.CreatedAt.IsZero() {
		tok.CreatedAt = time.Now().UTC()
	}
	payload := oauthAccessTokenPayload{Audience: tok.Audience, Scope: tok.Scope, ClientRevision: tok.ClientRevision}
	m := authTokenModel{
		TokenHash: tok.TokenHash, Kind: authTokenKindOAuthToken, RealmID: tok.RealmID, AccountID: tok.AccountID,
		ClientID: tok.ClientID, PayloadJSON: mustMarshal(payload, "{}"), ExpiresAt: tok.ExpiresAt, RevokedAt: tok.RevokedAt, CreatedAt: tok.CreatedAt,
	}
	return s.mapErr(s.db.WithContext(ctx).Create(&m).Error)
}

func (s *Store) GetOAuthAccessToken(ctx context.Context, tokenHash string) (domainid.OAuthAccessToken, error) {
	var m authTokenModel
	if err := s.db.WithContext(ctx).Take(&m, "token_hash = ? AND kind = ?", tokenHash, authTokenKindOAuthToken).Error; err != nil {
		return domainid.OAuthAccessToken{}, s.mapErr(err)
	}
	var payload oauthAccessTokenPayload
	if err := unmarshalJSONStrict("auth_tokens.payload_json", m.PayloadJSON, &payload); err != nil {
		return domainid.OAuthAccessToken{}, err
	}
	return domainid.OAuthAccessToken{
		TokenHash: m.TokenHash, RealmID: m.RealmID, ClientID: m.ClientID, AccountID: m.AccountID,
		Audience: payload.Audience, Scope: payload.Scope, ClientRevision: payload.ClientRevision, ExpiresAt: m.ExpiresAt, RevokedAt: m.RevokedAt, CreatedAt: m.CreatedAt,
	}, nil
}

func (s *Store) RevokeOAuthAccessToken(ctx context.Context, tokenHash string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	now := time.Now().UTC()
	res := s.db.WithContext(ctx).Model(&authTokenModel{}).Where("token_hash = ? AND kind = ?", tokenHash, authTokenKindOAuthToken).Update("revoked_at", &now)
	return s.checkAffectedOrExists(ctx, res, &authTokenModel{}, "token_hash = ? AND kind = ?", tokenHash, authTokenKindOAuthToken)
}

// --- IdPStore ---

func (s *Store) UpsertIdentityProvider(ctx context.Context, p domainid.IdentityProvider) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	now := time.Now().UTC()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	m := identityProviderModel{
		RealmID: p.RealmID, ID: p.ID, Name: p.Name, Kind: string(p.Kind), Enabled: p.Enabled, AutoRegister: p.AutoRegister,
		DefaultRoleIDsJSON: mustMarshal(p.DefaultRoleIDs, "[]"), ConfigCipher: p.ConfigCipher,
		PublicConfigJSON: mustMarshal(p.PublicConfig, "{}"), CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
	}
	return s.mapErr(s.db.WithContext(ctx).Clauses(clause.OnConflict{UpdateAll: true}).Create(&m).Error)
}

func (s *Store) GetIdentityProvider(ctx context.Context, realmID, id string) (domainid.IdentityProvider, error) {
	var m identityProviderModel
	if err := s.db.WithContext(ctx).Take(&m, "realm_id = ? AND id = ?", realmID, id).Error; err != nil {
		return domainid.IdentityProvider{}, s.mapErr(err)
	}
	return toIdentityProvider(m)
}

func (s *Store) ListIdentityProviders(ctx context.Context, realmID string) ([]domainid.IdentityProvider, error) {
	q := s.db.WithContext(ctx).Model(&identityProviderModel{})
	if realmID != "" {
		q = q.Where("realm_id = ?", realmID)
	}
	var models []identityProviderModel
	if err := q.Order("id ASC").Find(&models).Error; err != nil {
		return nil, err
	}
	out := make([]domainid.IdentityProvider, 0, len(models))
	for _, m := range models {
		p, err := toIdentityProvider(m)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func (s *Store) DeleteIdentityProvider(ctx context.Context, realmID, id string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	return s.checkAffected(s.db.WithContext(ctx).Delete(&identityProviderModel{}, "realm_id = ? AND id = ?", realmID, id))
}

func externalIdentityKey(realmID, providerID, issuer, subject string) string {
	buf, _ := json.Marshal([4]string{realmID, providerID, issuer, subject})
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:])
}

func (s *Store) UpsertExternalIdentity(ctx context.Context, ext domainid.ExternalIdentity) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	if ext.CreatedAt.IsZero() {
		ext.CreatedAt = time.Now().UTC()
	}
	m := externalIdentityModel{
		ID:      externalIdentityKey(ext.RealmID, ext.ProviderID, ext.Issuer, ext.Subject),
		RealmID: ext.RealmID, ProviderID: ext.ProviderID, Issuer: ext.Issuer, Subject: ext.Subject,
		AccountID: ext.AccountID, Email: ext.Email, EmailVerified: ext.EmailVerified, CreatedAt: ext.CreatedAt,
	}
	return s.runDBTx(ctx, func(db *gorm.DB) error {
		// Claim the unique subject atomically. A duplicate never overwrites its owner.
		if err := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&m).Error; err != nil {
			return s.mapErr(err)
		}
		var current externalIdentityModel
		if err := s.withRowUpdateLock(db).Where("id = ?", m.ID).Take(&current).Error; err != nil {
			return s.mapErr(err)
		}
		if current.AccountID != m.AccountID || current.RealmID != m.RealmID || current.ProviderID != m.ProviderID || current.Issuer != m.Issuer || current.Subject != m.Subject {
			return domain.ErrConflict
		}
		if current.Email == m.Email && current.EmailVerified == m.EmailVerified {
			return nil
		}
		return s.mapErr(db.Model(&current).Where("account_id = ?", m.AccountID).
			Select("Email", "EmailVerified").Updates(&m).Error)
	})
}

func (s *Store) GetExternalIdentity(ctx context.Context, realmID, providerID, issuer, subject string) (domainid.ExternalIdentity, error) {
	var m externalIdentityModel
	key := externalIdentityKey(realmID, providerID, issuer, subject)
	if err := s.db.WithContext(ctx).Take(&m, "id = ?", key).Error; err != nil {
		return domainid.ExternalIdentity{}, s.mapErr(err)
	}
	if m.RealmID != realmID || m.ProviderID != providerID || m.Issuer != issuer || m.Subject != subject {
		return domainid.ExternalIdentity{}, domain.ErrConflict
	}
	return domainid.ExternalIdentity{
		RealmID: m.RealmID, ProviderID: m.ProviderID, Issuer: m.Issuer, Subject: m.Subject,
		AccountID: m.AccountID, Email: m.Email, EmailVerified: m.EmailVerified, CreatedAt: m.CreatedAt,
	}, nil
}

func (s *Store) ListExternalIdentitiesByAccount(ctx context.Context, realmID, accountID string) ([]domainid.ExternalIdentity, error) {
	var rows []externalIdentityModel
	if err := s.db.WithContext(ctx).
		Where("realm_id = ? AND account_id = ?", realmID, accountID).
		Order("provider_id ASC, issuer ASC, subject ASC").
		Find(&rows).Error; err != nil {
		return nil, s.mapErr(err)
	}
	out := make([]domainid.ExternalIdentity, 0, len(rows))
	for _, m := range rows {
		out = append(out, domainid.ExternalIdentity{
			RealmID: m.RealmID, ProviderID: m.ProviderID, Issuer: m.Issuer, Subject: m.Subject,
			AccountID: m.AccountID, Email: m.Email, EmailVerified: m.EmailVerified, CreatedAt: m.CreatedAt,
		})
	}
	return out, nil
}

func (s *Store) DeleteExternalIdentity(ctx context.Context, realmID, accountID, providerID, issuer, subject string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	key := externalIdentityKey(realmID, providerID, issuer, subject)
	return s.checkAffected(s.db.WithContext(ctx).Delete(
		&externalIdentityModel{},
		"id = ? AND realm_id = ? AND account_id = ? AND provider_id = ? AND issuer = ? AND subject = ?",
		key, realmID, accountID, providerID, issuer, subject,
	))
}
