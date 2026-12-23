package iam

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/fastabc/fastiam/authkit/password"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastkit/cryptox"
	storage "github.com/fastabc/fastiam/store"
)

var (
	oauthScopePattern = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,64}$`)
)

// ClientPatch selectively updates fields on an existing Client.
type ClientPatch struct {
	Name               *string           `json:"name,omitempty"`
	Description        *string           `json:"description,omitempty"`
	Enabled            *bool             `json:"enabled,omitempty"`
	RequirePKCE        *bool             `json:"require_pkce,omitempty"`
	RedirectURIs       []string          `json:"redirect_uris,omitempty"`
	AllowedScopes      []string          `json:"allowed_scopes,omitempty"`
	WorkloadSPIFFEURI  *string           `json:"workload_spiffe_uri,omitempty"`
	AllowedPermissions []string          `json:"allowed_permissions,omitempty"`
	Metadata           map[string]string `json:"metadata,omitempty"`
}

// ClientService manages Realm-scoped Clients, confidential secret rotation, and SPIFFE validation.
type ClientService struct {
	store        storage.Store
	realms       *RealmRegistry
	tokens       *password.TokenRing
	clientGrants ClientGrantResolver
	secretPrefix string
}

// NewClientService creates a ClientService sharing the realm registry and signing TokenRing.
func NewClientService(store storage.Store, realms *RealmRegistry, tokens *password.TokenRing) (*ClientService, error) {
	if store == nil || realms == nil || tokens == nil {
		return nil, errors.New("iam: store, realm registry, and token ring are required")
	}
	return &ClientService{
		store:        store,
		realms:       realms,
		tokens:       tokens,
		secretPrefix: defaultClientSecretBase,
	}, nil
}

func (s *ClientService) effSecretPrefix() string {
	if s.secretPrefix != "" {
		return s.secretPrefix
	}
	return defaultClientSecretBase
}

// CreateClientOnTx validates and persists a new Client on an existing transaction.
func (s *ClientService) CreateClientOnTx(ctx context.Context, tx storage.Store, in domainid.ClientSpec) (domainid.Client, string, error) {
	rm, err := tx.GetRealm(ctx, strings.TrimSpace(in.RealmID))
	if errors.Is(err, domain.ErrNotFound) {
		return domainid.Client{}, "", ErrRealmNotFound
	}
	if err != nil {
		return domainid.Client{}, "", err
	}
	if !rm.Enabled {
		return domainid.Client{}, "", ErrRealmDisabled
	}

	id := strings.TrimSpace(in.ID)
	if id == "" {
		id, err = cryptox.RandomID("cli")
		if err != nil {
			return domainid.Client{}, "", err
		}
	} else if !realmIDPattern.MatchString(strings.ToLower(id)) {
		return domainid.Client{}, "", fmt.Errorf("%w: invalid client id %q", ErrInvalidClient, in.ID)
	}

	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	kind := in.Kind
	if kind == "" {
		kind = domainid.ClientKindWeb
	}

	client := domainid.Client{
		ClientCredentials:  in.ClientCredentials.Clone(),
		ID:                 id,
		RealmID:            rm.ID,
		Name:               strings.TrimSpace(in.Name),
		Description:        strings.TrimSpace(in.Description),
		Kind:               kind,
		Enabled:            enabled,
		Public:             in.Public,
		RequirePKCE:        in.RequirePKCE,
		RedirectURIs:       slices.Clone(in.RedirectURIs),
		AllowedScopes:      slices.Clone(in.AllowedScopes),
		WorkloadSPIFFEURI:  strings.TrimSpace(in.WorkloadSPIFFEURI),
		AllowedPermissions: slices.Clone(in.AllowedPermissions),
		Metadata:           maps.Clone(in.Metadata),
		Revision:           1,
	}
	if err := normalizeClient(&client); err != nil {
		return domainid.Client{}, "", err
	}

	if client.ClientCredentials != nil {
		if err := validateClientCredentialsBinding(ctx, tx, rm, client, s.clientGrants); err != nil {
			return domainid.Client{}, "", err
		}
	}

	var plainSecret string
	if !client.Public {
		raw, digest, err := s.tokens.Issue(s.effSecretPrefix(), clientSecretDomain(rm.ID, client.ID))
		if err != nil {
			return domainid.Client{}, "", err
		}
		plainSecret = raw
		client.SecretHash = digest
	}

	if err := tx.CreateClient(ctx, client); err != nil {
		return domainid.Client{}, "", err
	}
	loaded, err := tx.GetClient(ctx, rm.ID, client.ID)
	if err != nil {
		return domainid.Client{}, "", err
	}
	return loaded, plainSecret, nil
}

// CreateClient validates, persists, and returns a new Client plus its one-time plaintext secret
// (empty string for public SPA/native clients).
func (s *ClientService) CreateClient(ctx context.Context, in domainid.ClientSpec) (domainid.Client, string, error) {
	var (
		saved       domainid.Client
		plainSecret string
	)
	_, err := s.store.WithPolicyTx(ctx, func(tx storage.Store) error {
		var err error
		saved, plainSecret, err = s.CreateClientOnTx(ctx, tx, in)
		return err
	})
	if err != nil {
		return domainid.Client{}, "", err
	}
	return saved, plainSecret, nil
}

// GetClient retrieves a Client scoped strictly to realmID.
func (s *ClientService) GetClient(ctx context.Context, realmID, id string) (domainid.Client, error) {
	c, err := s.store.GetClient(ctx, strings.TrimSpace(realmID), strings.TrimSpace(id))
	if errors.Is(err, domain.ErrNotFound) {
		return domainid.Client{}, ErrClientNotFound
	}
	return c, err
}

// ListClients lists all Clients belonging to realmID.
func (s *ClientService) ListClients(ctx context.Context, realmID string) ([]domainid.Client, error) {
	if _, err := s.realms.Get(ctx, realmID); err != nil {
		return nil, err
	}
	return s.store.ListClients(ctx, strings.TrimSpace(realmID))
}

// UpdateClientOnTx applies patch to a Client on an existing transaction and returns (before, after).
func (s *ClientService) UpdateClientOnTx(ctx context.Context, tx storage.Store, realmID, id string, patch ClientPatch) (domainid.Client, domainid.Client, error) {
	realmID = strings.TrimSpace(realmID)
	id = strings.TrimSpace(id)
	c, err := tx.GetClient(ctx, realmID, id)
	if errors.Is(err, domain.ErrNotFound) {
		return domainid.Client{}, domainid.Client{}, ErrClientNotFound
	}
	if err != nil {
		return domainid.Client{}, domainid.Client{}, err
	}
	before := c.Clone()
	if patch.Name != nil {
		c.Name = strings.TrimSpace(*patch.Name)
	}
	if patch.Description != nil {
		c.Description = strings.TrimSpace(*patch.Description)
	}
	if patch.Enabled != nil {
		c.Enabled = *patch.Enabled
	}
	if patch.RequirePKCE != nil {
		c.RequirePKCE = *patch.RequirePKCE
	}
	if patch.RedirectURIs != nil {
		c.RedirectURIs = slices.Clone(patch.RedirectURIs)
	}
	if patch.AllowedScopes != nil {
		c.AllowedScopes = slices.Clone(patch.AllowedScopes)
	}
	if patch.WorkloadSPIFFEURI != nil {
		c.WorkloadSPIFFEURI = strings.TrimSpace(*patch.WorkloadSPIFFEURI)
	}
	if patch.AllowedPermissions != nil {
		c.AllowedPermissions = slices.Clone(patch.AllowedPermissions)
	}
	if patch.Metadata != nil {
		c.Metadata = maps.Clone(patch.Metadata)
	}
	if err := normalizeClient(&c); err != nil {
		return domainid.Client{}, domainid.Client{}, err
	}
	if err := tx.UpdateClient(ctx, c); err != nil {
		return domainid.Client{}, domainid.Client{}, err
	}
	loaded, err := tx.GetClient(ctx, realmID, id)
	if err != nil {
		return domainid.Client{}, domainid.Client{}, err
	}
	return before, loaded, nil
}

// UpdateClient applies patch to a Client inside WithPolicyTx (bumping Client.Revision).
func (s *ClientService) UpdateClient(ctx context.Context, realmID, id string, patch ClientPatch) (domainid.Client, error) {
	var saved domainid.Client
	_, err := s.store.WithPolicyTx(ctx, func(tx storage.Store) error {
		var err error
		_, saved, err = s.UpdateClientOnTx(ctx, tx, realmID, id, patch)
		return err
	})
	if err != nil {
		return domainid.Client{}, err
	}
	return saved, nil
}

// RotateSecretOnTx rotates a confidential Client's secret on an existing transaction.
func (s *ClientService) RotateSecretOnTx(ctx context.Context, tx storage.Store, realmID, id string) (domainid.Client, string, error) {
	realmID = strings.TrimSpace(realmID)
	id = strings.TrimSpace(id)
	c, err := tx.GetClient(ctx, realmID, id)
	if errors.Is(err, domain.ErrNotFound) {
		return domainid.Client{}, "", ErrClientNotFound
	}
	if err != nil {
		return domainid.Client{}, "", err
	}
	if c.Public {
		return domainid.Client{}, "", fmt.Errorf("%w: public clients do not have a client_secret", ErrInvalidClient)
	}
	raw, digest, err := s.tokens.Issue(s.effSecretPrefix(), clientSecretDomain(realmID, c.ID))
	if err != nil {
		return domainid.Client{}, "", err
	}
	c.SecretHash = digest
	if err := tx.UpdateClient(ctx, c); err != nil {
		return domainid.Client{}, "", err
	}
	loaded, err := tx.GetClient(ctx, realmID, id)
	if err != nil {
		return domainid.Client{}, "", err
	}
	return loaded, raw, nil
}

// RotateSecret generates a new confidential Client secret inside WithPolicyTx,
// bumping Client.Revision so previously issued authorization codes and access tokens become invalid.
func (s *ClientService) RotateSecret(ctx context.Context, realmID, id string) (domainid.Client, string, error) {
	var (
		saved       domainid.Client
		plainSecret string
	)
	_, err := s.store.WithPolicyTx(ctx, func(tx storage.Store) error {
		var err error
		saved, plainSecret, err = s.RotateSecretOnTx(ctx, tx, realmID, id)
		return err
	})
	if err != nil {
		return domainid.Client{}, "", err
	}
	return saved, plainSecret, nil
}

// DeleteClientOnTx deletes a Client on an existing transaction and returns the deleted record.
func (s *ClientService) DeleteClientOnTx(ctx context.Context, tx storage.Store, realmID, id string) (domainid.Client, error) {
	realmID = strings.TrimSpace(realmID)
	id = strings.TrimSpace(id)
	existing, err := tx.GetClient(ctx, realmID, id)
	if errors.Is(err, domain.ErrNotFound) {
		return domainid.Client{}, ErrClientNotFound
	}
	if err != nil {
		return domainid.Client{}, err
	}
	if err := tx.DeleteClient(ctx, realmID, id); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return domainid.Client{}, ErrClientNotFound
		}
		return domainid.Client{}, err
	}
	return existing, nil
}

// DeleteClient deletes a Client inside WithPolicyTx.
func (s *ClientService) DeleteClient(ctx context.Context, realmID, id string) error {
	_, err := s.store.WithPolicyTx(ctx, func(tx storage.Store) error {
		_, err := s.DeleteClientOnTx(ctx, tx, realmID, id)
		return err
	})
	return err
}

// VerifySecret checks a confidential Client's plaintext secret in constant time (supporting TokenRing rotation).
func (s *ClientService) VerifySecret(c domainid.Client, plainSecret string) bool {
	if c.Public {
		return plainSecret == "" && c.SecretHash == "" && c.RequirePKCE
	}
	if plainSecret == "" || c.SecretHash == "" {
		return false
	}
	return s.tokens.VerifyDigest(s.effSecretPrefix(), clientSecretDomain(c.RealmID, c.ID), plainSecret, c.SecretHash)
}

// ValidateSPIFFEURI strictly validates a SPIFFE workload URI (spiffe://<trust-domain>/<workload-path>).
func ValidateSPIFFEURI(raw string) error {
	if err := domain.ValidateSPIFFEURI(raw); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSPIFFEURI, err)
	}
	return nil
}

func clientSecretDomain(realmID, clientID string) string {
	return password.Domain("client", realmID, clientID)
}

func normalizeClient(c *domainid.Client) error {
	c.Name = strings.TrimSpace(c.Name)
	c.Description = strings.TrimSpace(c.Description)
	if c.Name == "" || len(c.Name) > 255 || len(c.Description) > 4096 {
		return fmt.Errorf("%w: name is required (1..255 chars)", ErrInvalidClient)
	}
	switch c.Kind {
	case domainid.ClientKindWeb:
	case domainid.ClientKindSPA:
		c.Public = true
		c.RequirePKCE = true
	case domainid.ClientKindService, domainid.ClientKindM2M:
		if c.Public {
			return fmt.Errorf("%w: service/m2m clients must be confidential", ErrInvalidClient)
		}
	default:
		return fmt.Errorf("%w: unsupported kind %q", ErrInvalidClient, c.Kind)
	}
	if c.Public {
		c.RequirePKCE = true
		c.SecretHash = ""
	}

	if g := c.ClientCredentials; g != nil {
		if c.Kind != domainid.ClientKindService || c.Public || c.RequirePKCE || len(c.RedirectURIs) != 0 || len(c.AllowedScopes) != 0 || c.WorkloadSPIFFEURI != "" || len(c.AllowedPermissions) != 0 {
			return fmt.Errorf("%w: client_credentials requires a confidential service client without browser or workload grants", ErrInvalidClient)
		}
		g.TenantID, g.SiteID, g.ServiceAccountID = strings.TrimSpace(g.TenantID), strings.TrimSpace(g.SiteID), strings.TrimSpace(g.ServiceAccountID)
		if g.TenantID == "" || g.SiteID == "" || g.ServiceAccountID == "" {
			return fmt.Errorf("%w: client_credentials requires tenant_id, site_id and service_account_id", ErrInvalidClient)
		}
		for _, permission := range g.Permissions {
			if !oauthScopePattern.MatchString(permission) {
				return fmt.Errorf("%w: %w", ErrInvalidClient, ErrInvalidScope)
			}
		}
		permissions, err := machinePermissions(strings.Join(g.Permissions, " "), nil)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidClient, err)
		}
		g.Permissions = permissions
	}

	if c.WorkloadSPIFFEURI != "" {
		if err := ValidateSPIFFEURI(c.WorkloadSPIFFEURI); err != nil {
			return err
		}
	}

	// Interactive clients (web/spa) require at least one validated RedirectURI and scope list.
	if (c.Kind == domainid.ClientKindWeb || c.Kind == domainid.ClientKindSPA) && len(c.RedirectURIs) == 0 {
		return fmt.Errorf("%w: interactive clients require at least one redirect_uri", ErrInvalidRedirectURI)
	}
	if len(c.RedirectURIs) > 32 {
		return fmt.Errorf("%w: too many redirect_uris", ErrInvalidRedirectURI)
	}
	for i, raw := range c.RedirectURIs {
		clean, err := validateClientRedirectURI(raw)
		if err != nil {
			return err
		}
		c.RedirectURIs[i] = clean
	}

	if len(c.AllowedScopes) == 0 && (c.Kind == domainid.ClientKindWeb || c.Kind == domainid.ClientKindSPA) {
		c.AllowedScopes = []string{"openid", "profile", "email"}
	}
	if len(c.AllowedScopes) > 0 {
		cleanScopes := make([]string, 0, len(c.AllowedScopes))
		seen := make(map[string]struct{}, len(c.AllowedScopes))
		for _, sc := range c.AllowedScopes {
			sc = strings.TrimSpace(sc)
			if !oauthScopePattern.MatchString(sc) {
				return fmt.Errorf("%w: %q", ErrInvalidScope, sc)
			}
			if _, dup := seen[sc]; !dup {
				seen[sc] = struct{}{}
				cleanScopes = append(cleanScopes, sc)
			}
		}
		c.AllowedScopes = cleanScopes
	}

	if len(c.AllowedPermissions) > 0 {
		cleanPerms := make([]string, 0, len(c.AllowedPermissions))
		seen := make(map[string]struct{}, len(c.AllowedPermissions))
		for _, perm := range c.AllowedPermissions {
			perm = strings.TrimSpace(perm)
			if perm == "" {
				continue
			}
			if _, dup := seen[perm]; !dup {
				seen[perm] = struct{}{}
				cleanPerms = append(cleanPerms, perm)
			}
		}
		c.AllowedPermissions = cleanPerms
	}

	return nil
}

func validateClientRedirectURI(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || len(raw) > 2048 || strings.ContainsAny(raw, "#\\ \t\r\n") {
		return "", ErrInvalidRedirectURI
	}
	host := strings.ToLower(u.Hostname())
	ip, _ := netip.ParseAddr(host)
	isLoopback := host == "localhost" || (ip.IsValid() && ip.Zone() == "" && ip.Unmap().IsLoopback())
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback) {
		return "", ErrInvalidRedirectURI
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || q.Has("code") || q.Has("state") || q.Has("error") {
		return "", ErrInvalidRedirectURI
	}
	return raw, nil
}
