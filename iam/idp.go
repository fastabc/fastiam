package iam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fastabc/fastiam/audit"
	"github.com/fastabc/fastiam/authkit/ldap"
	"github.com/fastabc/fastiam/authkit/oauth2"
	oauth2catalog "github.com/fastabc/fastiam/authkit/oauth2/catalog"
	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/cryptox"
)

// OAuthIdPConfig holds the full (secret-bearing) configuration encrypted in IdentityProvider.ConfigCipher.
type OAuthIdPConfig struct {
	ClientID           string   `json:"client_id"`
	ClientSecret       string   `json:"client_secret,omitempty"`
	Tenant             string   `json:"tenant,omitempty"`
	Domain             string   `json:"domain,omitempty"`
	Policy             string   `json:"policy,omitempty"`
	Host               string   `json:"host,omitempty"`
	APIKey             string   `json:"api_key,omitempty"`
	Issuer             string   `json:"issuer,omitempty"`
	AuthURL            string   `json:"auth_url,omitempty"`
	TokenURL           string   `json:"token_url,omitempty"`
	UserInfoURL        string   `json:"user_info_url,omitempty"`
	JWKSURL            string   `json:"jwks_url,omitempty"`
	GitHubEmailsURL    string   `json:"github_emails_url,omitempty"`
	BitbucketEmailsURL string   `json:"bitbucket_emails_url,omitempty"`
	QQOpenIDURL        string   `json:"qq_openid_url,omitempty"`
	RedirectURL        string   `json:"redirect_url,omitempty"`
	Scopes             []string `json:"scopes,omitempty"`
	PKCE               *bool    `json:"pkce,omitempty"`
	AllowedDomains     []string `json:"allowed_domains,omitempty"`
}

// OAuthIdPInput is the admin input for creating or updating a Realm-scoped OAuth2/OIDC IdentityProvider.
type OAuthIdPInput struct {
	ID             string           `json:"id"`
	Name           string           `json:"name,omitempty"`
	Kind           domainid.IdPKind `json:"kind"` // Any built-in oauth2 preset, "oidc", or "custom"
	Enabled        bool             `json:"enabled"`
	AutoRegister   bool             `json:"auto_register"`
	DefaultRoleIDs []string         `json:"default_role_ids,omitempty"`
	Config         OAuthIdPConfig   `json:"config"`
}

// LDAPIdPInput is the admin input for creating or updating a Realm-scoped LDAPv3 IdentityProvider.
type LDAPIdPInput struct {
	ID             string      `json:"id"`
	Name           string      `json:"name,omitempty"`
	Enabled        bool        `json:"enabled"`
	AutoRegister   bool        `json:"auto_register"`
	DefaultRoleIDs []string    `json:"default_role_ids,omitempty"`
	Config         ldap.Config `json:"config"`
}

// IdPService manages per-realm OAuth2/OIDC and LDAPv3 Identity Providers with SecretBox AAD encryption.
type IdPService struct {
	store             storage.Store
	realms            *RealmRegistry
	secretBox         *cryptox.SecretBox
	audit             *audit.Recorder
	now               func() time.Time
	allowPrivateIPs   bool
	allowLoopback     bool
	allowLoopbackLDAP bool
}

// SetAudit attaches an operational audit recorder for IdP upsert and delete operations.
func (s *IdPService) SetAudit(aud *audit.Recorder) { s.audit = aud }

// SetClock overrides the clock used for audit timestamps.
func (s *IdPService) SetClock(fn func() time.Time) { s.now = fn }

func (s *IdPService) clock() time.Time {
	if s != nil && s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

// NewIdPService creates an IdPService.
func NewIdPService(store storage.Store, realms *RealmRegistry, box *cryptox.SecretBox, allowPrivateIPs bool) (*IdPService, error) {
	if store == nil || realms == nil || box == nil {
		return nil, errors.New("iam: store, realm registry, and secretbox are required")
	}
	return &IdPService{
		store:           store,
		realms:          realms,
		secretBox:       box,
		allowPrivateIPs: allowPrivateIPs,
	}, nil
}

// SetAllowLoopback enables loopback OAuth provider endpoints (for local dev/testing only).
func (s *IdPService) SetAllowLoopback(allow bool) {
	s.allowLoopback = allow
}

// SetAllowLoopbackLDAP enables loopback LDAP test connections (for local dev/testing only).
func (s *IdPService) SetAllowLoopbackLDAP(allow bool) {
	s.allowLoopbackLDAP = allow
}

func idpConfigAAD(realmID, idpID string) string {
	return "idp_config:" + realmID + ":" + idpID
}

// UpsertOAuthProviderOnTx validates, encrypts with AAD, and persists an OAuth2/OIDC IdP on an existing transaction.
func (s *IdPService) UpsertOAuthProviderOnTx(ctx context.Context, tx storage.Store, realmID string, in OAuthIdPInput) (domainid.IdentityProvider, error) {
	rm, err := tx.GetRealm(ctx, strings.TrimSpace(realmID))
	if errors.Is(err, domain.ErrNotFound) {
		return domainid.IdentityProvider{}, ErrRealmNotFound
	}
	if err != nil {
		return domainid.IdentityProvider{}, err
	}
	id := strings.ToLower(strings.TrimSpace(in.ID))
	if !realmIDPattern.MatchString(id) {
		return domainid.IdentityProvider{}, fmt.Errorf("%w: invalid idp id %q", ErrInvalidIdP, in.ID)
	}
	kind := domainid.IdPKind(strings.ToLower(strings.TrimSpace(string(in.Kind))))
	if kind == "" {
		kind = domainid.IdPKind(id)
	}
	if !isOAuthIdPKind(kind) {
		return domainid.IdentityProvider{}, fmt.Errorf("%w: unsupported oauth idp kind %q", ErrInvalidIdP, kind)
	}

	cfg := in.Config
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	cfg.ClientSecret = strings.TrimSpace(cfg.ClientSecret)
	cfg.Tenant = strings.TrimSpace(cfg.Tenant)
	cfg.Domain = strings.TrimRight(strings.TrimSpace(cfg.Domain), "/")
	cfg.Policy = strings.TrimSpace(cfg.Policy)
	cfg.Host = strings.TrimSpace(cfg.Host)
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)
	cfg.Issuer = strings.TrimSpace(cfg.Issuer)
	cfg.AuthURL = strings.TrimSpace(cfg.AuthURL)
	cfg.TokenURL = strings.TrimSpace(cfg.TokenURL)
	cfg.UserInfoURL = strings.TrimSpace(cfg.UserInfoURL)
	cfg.JWKSURL = strings.TrimSpace(cfg.JWKSURL)
	cfg.GitHubEmailsURL = strings.TrimSpace(cfg.GitHubEmailsURL)
	cfg.BitbucketEmailsURL = strings.TrimSpace(cfg.BitbucketEmailsURL)
	cfg.QQOpenIDURL = strings.TrimSpace(cfg.QQOpenIDURL)
	cfg.RedirectURL = strings.TrimSpace(cfg.RedirectURL)
	cfg.Scopes = cleanStringSlice(cfg.Scopes)
	cfg.AllowedDomains = cleanLowerSlice(cfg.AllowedDomains)

	// Preserve existing secret (and optional API key) on update ONLY when endpoints and client_id have not changed.
	if cfg.ClientSecret == "" || cfg.APIKey == "" {
		if existing, err := tx.GetIdentityProvider(ctx, rm.ID, id); err == nil && existing.ConfigCipher != "" && existing.Kind == kind {
			if prev, err := s.DecryptOAuthConfig(existing); err == nil {
				endpointsChanged := prev.ClientID != cfg.ClientID ||
					prev.Tenant != cfg.Tenant ||
					prev.Domain != cfg.Domain ||
					prev.Policy != cfg.Policy ||
					prev.Host != cfg.Host ||
					prev.Issuer != cfg.Issuer ||
					prev.AuthURL != cfg.AuthURL ||
					prev.TokenURL != cfg.TokenURL ||
					prev.UserInfoURL != cfg.UserInfoURL ||
					prev.JWKSURL != cfg.JWKSURL ||
					prev.GitHubEmailsURL != cfg.GitHubEmailsURL ||
					prev.BitbucketEmailsURL != cfg.BitbucketEmailsURL ||
					prev.QQOpenIDURL != cfg.QQOpenIDURL ||
					!equalBoolPtr(prev.PKCE, cfg.PKCE)
				if cfg.ClientSecret == "" && prev.ClientSecret != "" {
					if endpointsChanged {
						return domainid.IdentityProvider{}, fmt.Errorf("%w: changing provider endpoints or client_id requires an explicit client_secret", ErrInvalidIdP)
					}
					cfg.ClientSecret = prev.ClientSecret
				}
				if cfg.APIKey == "" && prev.APIKey != "" {
					if endpointsChanged {
						return domainid.IdentityProvider{}, fmt.Errorf("%w: changing provider endpoints or client_id requires an explicit api_key", ErrInvalidIdP)
					}
					cfg.APIKey = prev.APIKey
				}
			}
		}
	}

	if cfg.RedirectURL != "" {
		if err := oauth2.ValidateRedirectURL(cfg.RedirectURL, oauth2.WithURLAllowPrivateIPs(s.allowPrivateIPs)); err != nil {
			return domainid.IdentityProvider{}, fmt.Errorf("%w: invalid redirect_url: %v", ErrInvalidIdP, err)
		}
	}

	// Validate using authkit/oauth2 whenever enabled or when client_id is set.
	var resolved *oauth2.Provider
	if in.Enabled || cfg.ClientID != "" {
		resolved, err = oauth2.NewProvider(oauth2.ProviderConfig{
			ID:                 id,
			Kind:               string(kind),
			DisplayName:        strings.TrimSpace(in.Name),
			ClientID:           cfg.ClientID,
			ClientSecret:       cfg.ClientSecret,
			Tenant:             cfg.Tenant,
			Domain:             cfg.Domain,
			Policy:             cfg.Policy,
			Host:               cfg.Host,
			APIKey:             cfg.APIKey,
			Issuer:             cfg.Issuer,
			AuthURL:            cfg.AuthURL,
			TokenURL:           cfg.TokenURL,
			UserInfoURL:        cfg.UserInfoURL,
			JWKSURL:            cfg.JWKSURL,
			GitHubEmailsURL:    cfg.GitHubEmailsURL,
			BitbucketEmailsURL: cfg.BitbucketEmailsURL,
			QQOpenIDURL:        cfg.QQOpenIDURL,
			Scopes:             cfg.Scopes,
			PKCE:               cfg.PKCE,
		}, oauth2.WithProviderAllowPrivateIPs(s.allowPrivateIPs), oauth2.WithProviderAllowLoopback(s.allowLoopback))
		if err != nil {
			return domainid.IdentityProvider{}, fmt.Errorf("%w: %v", ErrInvalidIdP, err)
		}
	}

	rawJSON, err := json.Marshal(cfg)
	if err != nil {
		return domainid.IdentityProvider{}, err
	}
	cipher, err := s.secretBox.Seal(rawJSON, []byte(idpConfigAAD(rm.ID, id)))
	if err != nil {
		return domainid.IdentityProvider{}, err
	}

	name := strings.TrimSpace(in.Name)
	if name == "" && resolved != nil {
		name = resolved.DisplayName()
	}
	if name == "" {
		name = id
	}

	pub := map[string]string{
		"client_id":  cfg.ClientID,
		"has_secret": strconv.FormatBool(cfg.ClientSecret != ""),
	}
	if cfg.Tenant != "" {
		pub["tenant"] = cfg.Tenant
	}
	if cfg.Domain != "" {
		pub["domain"] = cfg.Domain
	}
	if cfg.Policy != "" {
		pub["policy"] = cfg.Policy
	}
	if cfg.Host != "" {
		pub["host"] = cfg.Host
	}
	if cfg.APIKey != "" {
		pub["has_api_key"] = "true"
	}
	if cfg.Issuer != "" {
		pub["issuer"] = cfg.Issuer
	} else if resolved != nil {
		pub["issuer"] = resolved.Issuer()
	}
	if cfg.AuthURL != "" {
		pub["auth_url"] = cfg.AuthURL
	}
	if cfg.TokenURL != "" {
		pub["token_url"] = cfg.TokenURL
	}
	if cfg.UserInfoURL != "" {
		pub["user_info_url"] = cfg.UserInfoURL
	}
	if cfg.JWKSURL != "" {
		pub["jwks_url"] = cfg.JWKSURL
	}
	if cfg.RedirectURL != "" {
		pub["redirect_url"] = cfg.RedirectURL
	}
	if len(cfg.Scopes) > 0 {
		pub["scopes"] = strings.Join(cfg.Scopes, " ")
	}
	if len(cfg.AllowedDomains) > 0 {
		pub["allowed_domains"] = strings.Join(cfg.AllowedDomains, ",")
	}

	rec := domainid.IdentityProvider{
		RealmID:        rm.ID,
		ID:             id,
		Name:           name,
		Kind:           kind,
		Enabled:        in.Enabled,
		AutoRegister:   in.AutoRegister,
		DefaultRoleIDs: cleanStringSlice(in.DefaultRoleIDs),
		ConfigCipher:   cipher,
		PublicConfig:   pub,
	}

	if err := tx.UpsertIdentityProvider(ctx, rec); err != nil {
		return domainid.IdentityProvider{}, err
	}
	return tx.GetIdentityProvider(ctx, rm.ID, id)
}

// UpsertOAuthProvider validates, encrypts with AAD (realm_id, idp_id, "idp_config"), and persists an OAuth2/OIDC IdP.
func (s *IdPService) UpsertOAuthProvider(ctx context.Context, realmID string, in OAuthIdPInput) (domainid.IdentityProvider, error) {
	var saved domainid.IdentityProvider
	_, err := runAuditedTx(ctx, s.store, s.audit, func(tx storage.Store) error {
		var err error
		saved, err = s.UpsertOAuthProviderOnTx(ctx, tx, realmID, in)
		if err != nil {
			return err
		}
		if s.audit != nil {
			actorID, actorName := auditActorFromContext(ctx, "")
			scopeID := ""
			if rm, err := tx.GetRealm(ctx, saved.RealmID); err == nil {
				scopeID = rm.RootScopeID
			}
			return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
				RealmID:      saved.RealmID,
				ActorID:      actorID,
				ActorName:    actorName,
				ScopeID:      scopeID,
				ResourceType: "idp",
				ResourceID:   saved.ID,
				Action:       domainaudit.ActionIdPUpsert,
				Target:       saved.ID,
				Result:       domainaudit.OutcomeSuccess,
				Detail:       map[string]any{"kind": saved.Kind, "enabled": saved.Enabled},
				OccurredAt:   s.clock(),
			})
		}
		return nil
	}, true)
	if err != nil {
		return domainid.IdentityProvider{}, err
	}
	return saved, nil
}

// UpsertLDAPProviderOnTx validates, encrypts with AAD, and persists an LDAPv3 IdP on an existing transaction.
func (s *IdPService) UpsertLDAPProviderOnTx(ctx context.Context, tx storage.Store, realmID string, in LDAPIdPInput) (domainid.IdentityProvider, error) {
	rm, err := tx.GetRealm(ctx, strings.TrimSpace(realmID))
	if errors.Is(err, domain.ErrNotFound) {
		return domainid.IdentityProvider{}, ErrRealmNotFound
	}
	if err != nil {
		return domainid.IdentityProvider{}, err
	}
	id := strings.ToLower(strings.TrimSpace(in.ID))
	if id == "" {
		id = "ldap"
	}
	if !realmIDPattern.MatchString(id) {
		return domainid.IdentityProvider{}, fmt.Errorf("%w: invalid idp id %q", ErrInvalidIdP, in.ID)
	}

	cfg := in.Config.Normalized()
	cfg.Enabled = in.Enabled

	// Preserve existing BindPassword on update ONLY if host/port/bind_dn/TLS mode did not change.
	if cfg.BindPassword == "" && cfg.BindDN != "" {
		if existing, err := tx.GetIdentityProvider(ctx, rm.ID, id); err == nil && existing.ConfigCipher != "" && existing.Kind == domainid.IdPKindLDAP {
			if prev, err := s.DecryptLDAPConfig(existing); err == nil && prev.BindPassword != "" {
				if prev.Host != cfg.Host || prev.Port != cfg.Port || prev.BindDN != cfg.BindDN || prev.UseTLS != cfg.UseTLS || prev.StartTLS != cfg.StartTLS {
					return domainid.IdentityProvider{}, fmt.Errorf("%w: changing LDAP host, TLS mode, or bind_dn requires an explicit bind_password", ErrInvalidIdP)
				}
				cfg.BindPassword = prev.BindPassword
			}
		}
	}

	if in.Enabled || cfg.Host != "" {
		if err := cfg.Validate(); err != nil {
			return domainid.IdentityProvider{}, fmt.Errorf("%w: %v", ErrInvalidIdP, err)
		}
	}

	rawJSON, err := json.Marshal(cfg)
	if err != nil {
		return domainid.IdentityProvider{}, err
	}
	cipher, err := s.secretBox.Seal(rawJSON, []byte(idpConfigAAD(rm.ID, id)))
	if err != nil {
		return domainid.IdentityProvider{}, err
	}

	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = "LDAP Directory"
	}
	pub := map[string]string{
		"host":              cfg.Host,
		"port":              strconv.Itoa(cfg.Port),
		"use_tls":           strconv.FormatBool(cfg.UseTLS),
		"start_tls":         strconv.FormatBool(cfg.StartTLS),
		"base_dn":           cfg.BaseDN,
		"bind_dn":           cfg.BindDN,
		"has_bind_password": strconv.FormatBool(cfg.BindPassword != ""),
		"user_filter":       cfg.UserFilter,
		"email_attr":        cfg.EmailAttr,
		"name_attr":         cfg.NameAttr,
		"group_attr":        cfg.GroupAttr,
	}
	if cfg.GroupBaseDN != "" {
		pub["group_base_dn"] = cfg.GroupBaseDN
	}
	if cfg.GroupFilter != "" {
		pub["group_filter"] = cfg.GroupFilter
	}

	rec := domainid.IdentityProvider{
		RealmID:        rm.ID,
		ID:             id,
		Name:           name,
		Kind:           domainid.IdPKindLDAP,
		Enabled:        in.Enabled,
		AutoRegister:   in.AutoRegister,
		DefaultRoleIDs: cleanStringSlice(in.DefaultRoleIDs),
		ConfigCipher:   cipher,
		PublicConfig:   pub,
	}

	if err := tx.UpsertIdentityProvider(ctx, rec); err != nil {
		return domainid.IdentityProvider{}, err
	}
	return tx.GetIdentityProvider(ctx, rm.ID, id)
}

// UpsertLDAPProvider validates, encrypts with AAD (realm_id, idp_id, "idp_config"), and persists an LDAPv3 IdP.
func (s *IdPService) UpsertLDAPProvider(ctx context.Context, realmID string, in LDAPIdPInput) (domainid.IdentityProvider, error) {
	var saved domainid.IdentityProvider
	_, err := runAuditedTx(ctx, s.store, s.audit, func(tx storage.Store) error {
		var err error
		saved, err = s.UpsertLDAPProviderOnTx(ctx, tx, realmID, in)
		if err != nil {
			return err
		}
		if s.audit != nil {
			actorID, actorName := auditActorFromContext(ctx, "")
			scopeID := ""
			if rm, err := tx.GetRealm(ctx, saved.RealmID); err == nil {
				scopeID = rm.RootScopeID
			}
			return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
				RealmID:      saved.RealmID,
				ActorID:      actorID,
				ActorName:    actorName,
				ScopeID:      scopeID,
				ResourceType: "idp",
				ResourceID:   saved.ID,
				Action:       domainaudit.ActionIdPUpsert,
				Target:       saved.ID,
				Result:       domainaudit.OutcomeSuccess,
				Detail:       map[string]any{"kind": saved.Kind, "enabled": saved.Enabled},
				OccurredAt:   s.clock(),
			})
		}
		return nil
	}, true)
	if err != nil {
		return domainid.IdentityProvider{}, err
	}
	return saved, nil
}

// Get retrieves an IdentityProvider scoped to realmID.
func (s *IdPService) Get(ctx context.Context, realmID, id string) (domainid.IdentityProvider, error) {
	p, err := s.store.GetIdentityProvider(ctx, strings.TrimSpace(realmID), strings.ToLower(strings.TrimSpace(id)))
	if errors.Is(err, domain.ErrNotFound) {
		return domainid.IdentityProvider{}, ErrIdPNotFound
	}
	return p, err
}

// List returns all IdentityProviders configured for realmID.
func (s *IdPService) List(ctx context.Context, realmID string) ([]domainid.IdentityProvider, error) {
	if _, err := s.realms.Get(ctx, realmID); err != nil {
		return nil, err
	}
	return s.store.ListIdentityProviders(ctx, strings.TrimSpace(realmID))
}

// ListEnabledOAuth returns enabled OAuth2/OIDC providers for realmID sorted in canonical preset order.
func (s *IdPService) ListEnabledOAuth(ctx context.Context, realmID string) ([]domainid.IdentityProvider, error) {
	all, err := s.List(ctx, realmID)
	if err != nil {
		return nil, err
	}
	out := make([]domainid.IdentityProvider, 0, len(all))
	for _, p := range all {
		if p.Enabled && isOAuthIdPKind(p.Kind) {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b domainid.IdentityProvider) int {
		oa, ob := oauth2.CanonicalOrder(string(a.Kind)), oauth2.CanonicalOrder(string(b.Kind))
		if oa != ob {
			if oa < ob {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

// DeleteOnTx removes an IdentityProvider on an existing transaction and returns the deleted record.
func (s *IdPService) DeleteOnTx(ctx context.Context, tx storage.Store, realmID, id string) (domainid.IdentityProvider, error) {
	realmID = strings.TrimSpace(realmID)
	id = strings.ToLower(strings.TrimSpace(id))
	existing, err := tx.GetIdentityProvider(ctx, realmID, id)
	if errors.Is(err, domain.ErrNotFound) {
		return domainid.IdentityProvider{}, ErrIdPNotFound
	}
	if err != nil {
		return domainid.IdentityProvider{}, err
	}
	if err := tx.DeleteIdentityProvider(ctx, realmID, id); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return domainid.IdentityProvider{}, ErrIdPNotFound
		}
		return domainid.IdentityProvider{}, err
	}
	return existing, nil
}

// Delete removes an IdentityProvider inside WithPolicyTx.
func (s *IdPService) Delete(ctx context.Context, realmID, id string) error {
	_, err := runAuditedTx(ctx, s.store, s.audit, func(tx storage.Store) error {
		deleted, err := s.DeleteOnTx(ctx, tx, realmID, id)
		if err != nil {
			return err
		}
		if s.audit != nil {
			actorID, actorName := auditActorFromContext(ctx, "")
			scopeID := ""
			if rm, err := tx.GetRealm(ctx, deleted.RealmID); err == nil {
				scopeID = rm.RootScopeID
			}
			return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
				RealmID:      deleted.RealmID,
				ActorID:      actorID,
				ActorName:    actorName,
				ScopeID:      scopeID,
				ResourceType: "idp",
				ResourceID:   deleted.ID,
				Action:       domainaudit.ActionIdPDelete,
				Target:       deleted.ID,
				Result:       domainaudit.OutcomeSuccess,
				Detail:       map[string]any{"kind": deleted.Kind},
				OccurredAt:   s.clock(),
			})
		}
		return nil
	}, true)
	return err
}

// DecryptOAuthConfig opens the AAD-authenticated ConfigCipher for an OAuth2/OIDC IdentityProvider.
func (s *IdPService) DecryptOAuthConfig(idp domainid.IdentityProvider) (OAuthIdPConfig, error) {
	if idp.ConfigCipher == "" {
		return OAuthIdPConfig{}, fmt.Errorf("%w: missing encrypted config", ErrInvalidIdP)
	}
	plain, err := s.secretBox.Open(idp.ConfigCipher, []byte(idpConfigAAD(idp.RealmID, idp.ID)))
	if err != nil {
		return OAuthIdPConfig{}, fmt.Errorf("%w: failed to decrypt provider config", ErrInvalidIdP)
	}
	var cfg OAuthIdPConfig
	if err := json.Unmarshal([]byte(plain), &cfg); err != nil {
		return OAuthIdPConfig{}, fmt.Errorf("%w: corrupted provider config", ErrInvalidIdP)
	}
	return cfg, nil
}

// DecryptLDAPConfig opens the AAD-authenticated ConfigCipher for an LDAP IdentityProvider.
func (s *IdPService) DecryptLDAPConfig(idp domainid.IdentityProvider) (ldap.Config, error) {
	if idp.ConfigCipher == "" {
		return ldap.Config{}, fmt.Errorf("%w: missing encrypted ldap config", ErrInvalidIdP)
	}
	plain, err := s.secretBox.Open(idp.ConfigCipher, []byte(idpConfigAAD(idp.RealmID, idp.ID)))
	if err != nil {
		return ldap.Config{}, fmt.Errorf("%w: failed to decrypt ldap config", ErrInvalidIdP)
	}
	var cfg ldap.Config
	if err := json.Unmarshal([]byte(plain), &cfg); err != nil {
		return ldap.Config{}, fmt.Errorf("%w: corrupted ldap config", ErrInvalidIdP)
	}
	cfg.Enabled = idp.Enabled
	return cfg.Normalized(), nil
}

// TestLDAPConnection verifies connectivity and service bind for a persisted Realm LDAP IdP.
func (s *IdPService) TestLDAPConnection(ctx context.Context, realmID, idpID string) error {
	idp, err := s.Get(ctx, realmID, idpID)
	if err != nil {
		return err
	}
	if idp.Kind != domainid.IdPKindLDAP {
		return fmt.Errorf("%w: provider %q is not an LDAP identity provider", ErrInvalidIdP, idp.ID)
	}
	cfg, err := s.DecryptLDAPConfig(idp)
	if err != nil {
		return err
	}
	cfg.AllowLoopback = s.allowLoopbackLDAP
	return ldap.TestConnection(ctx, cfg)
}

// TestLDAPConfig verifies connectivity and service bind for an unsaved LDAP Config.
func (s *IdPService) TestLDAPConfig(ctx context.Context, cfg ldap.Config) error {
	if s.allowLoopbackLDAP {
		cfg.AllowLoopback = true
	}
	return ldap.TestConnection(ctx, cfg)
}

// OAuthProviderCatalog returns all supported OAuth2/OIDC provider descriptors ordered by popularity,
// enriched with IAM-layer policy fields (redirect_url, allowed_domains) for host admin UIs.
func (s *IdPService) OAuthProviderCatalog() []oauth2catalog.PresetDescriptor {
	all := oauth2catalog.AllProviderDescriptors()
	for i := range all {
		kind := all[i].Kind
		all[i].Fields = append(all[i].Fields,
			oauth2catalog.ConfigFieldDescriptor{
				Key:           "redirect_url",
				EnvKey:        oauth2catalog.EnvVarKey(kind, "redirect_url"),
				Label:         "Redirect URL",
				LabelZH:       "回调地址 (Redirect URL)",
				Type:          "url",
				Advanced:      true,
				Placeholder:   "https://your-host.example.com/auth/oauth/" + kind + "/callback",
				Description:   "Optional explicit callback URL registered at the provider; leave blank to derive from host base URL.",
				DescriptionZH: "可选：在第三方平台登记的精确回调地址；留空时由宿主基础地址自动拼接。",
			},
			oauth2catalog.ConfigFieldDescriptor{
				Key:           "allowed_domains",
				EnvKey:        oauth2catalog.EnvVarKey(kind, "allowed_domains"),
				Label:         "Allowed Email Domains",
				LabelZH:       "允许的邮箱域名白名单",
				Type:          "string_list",
				Advanced:      true,
				Placeholder:   "example.com, corp.example.com",
				Description:   "Optional comma-separated email domain allowlist (requires verified email).",
				DescriptionZH: "可选：限制仅允许指定已验证邮箱域名的用户登录或绑定。",
			},
		)
	}
	return all
}

func (s *IdPService) buildOAuthProvider(idp domainid.IdentityProvider, cfg OAuthIdPConfig) (*oauth2.Provider, error) {
	return oauth2.NewProvider(oauth2.ProviderConfig{
		ID:                 idp.ID,
		Kind:               string(idp.Kind),
		DisplayName:        idp.Name,
		ClientID:           cfg.ClientID,
		ClientSecret:       cfg.ClientSecret,
		Tenant:             cfg.Tenant,
		Domain:             cfg.Domain,
		Policy:             cfg.Policy,
		Host:               cfg.Host,
		APIKey:             cfg.APIKey,
		Issuer:             cfg.Issuer,
		AuthURL:            cfg.AuthURL,
		TokenURL:           cfg.TokenURL,
		UserInfoURL:        cfg.UserInfoURL,
		JWKSURL:            cfg.JWKSURL,
		GitHubEmailsURL:    cfg.GitHubEmailsURL,
		BitbucketEmailsURL: cfg.BitbucketEmailsURL,
		QQOpenIDURL:        cfg.QQOpenIDURL,
		Scopes:             cfg.Scopes,
		PKCE:               cfg.PKCE,
	}, oauth2.WithProviderAllowPrivateIPs(s.allowPrivateIPs), oauth2.WithProviderAllowLoopback(s.allowLoopback))
}

func equalBoolPtr(a, b *bool) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func isOAuthIdPKind(kind domainid.IdPKind) bool {
	k := strings.ToLower(strings.TrimSpace(string(kind)))
	return oauth2.IsBuiltinPreset(k) || k == oauth2.PresetOIDC || k == oauth2.PresetCustom
}

func cleanStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func cleanLowerSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}
