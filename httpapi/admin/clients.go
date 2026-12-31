package admin

import (
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastiam/authkit/ldap"
	"github.com/fastabc/fastiam/domain"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/policy"
	"github.com/fastabc/fastkit/pagex"
)

const RotateSecretAction = "client:apps.rotate_secret"

type clientView struct {
	ID          string        `json:"id"`
	ClientID    string        `json:"client_id"`
	Name        string        `json:"name"`
	Kind        id.ClientKind `json:"kind"`
	Enabled     bool          `json:"enabled"`
	Redirects   []string      `json:"redirect_uris,omitempty"`
	Permissions []string      `json:"allowed_permissions,omitempty"`
	Workload    string        `json:"workload_spiffe_uri,omitempty"`
	CreatedAt   time.Time     `json:"created_at"`
	Secret      string        `json:"client_secret,omitempty"`
}

func publicClient(v id.Client) clientView {
	return clientView{ID: v.ID, ClientID: v.ID, Name: v.Name, Kind: v.Kind, Enabled: v.Enabled, Redirects: v.RedirectURIs,
		Permissions: v.AllowedPermissions, Workload: v.WorkloadSPIFFEURI, CreatedAt: v.CreatedAt}
}

func (c *request) listClients() (any, error) {
	qLower := strings.ToLower(strings.TrimSpace(c.query.Get("q")))
	kindFilter := id.ClientKind(strings.TrimSpace(c.query.Get("kind")))
	if kindFilter != "" {
		switch kindFilter {
		case id.ClientKindWeb, id.ClientKindSPA, id.ClientKindService, id.ClientKindM2M:
		default:
			return nil, invalidField("kind", "invalid client kind")
		}
	}
	enabledFilter, err := parseBoolParam(c.query, "enabled")
	if err != nil {
		return nil, err
	}
	hasSort := c.query.Get("sort") != "" || c.query.Get("sort_by") != "" || c.query.Get("sort_dir") != ""
	sortBy, sortDir, err := parseSort(c.query, "created_at", "desc", "name", "kind", "created_at")
	if err != nil {
		return nil, err
	}
	list, err := c.tx.ListClients(c.ctx, c.realm.ID)
	if err != nil {
		return nil, err
	}
	out := make([]clientView, 0, len(list))
	for _, v := range list {
		if kindFilter != "" && v.Kind != kindFilter {
			continue
		}
		if enabledFilter != nil && v.Enabled != *enabledFilter {
			continue
		}
		if qLower != "" {
			hay := strings.ToLower(strings.Join([]string{v.ID, v.Name, v.WorkloadSPIFFEURI}, " "))
			if !strings.Contains(hay, qLower) {
				continue
			}
		}
		out = append(out, publicClient(v))
	}
	if hasSort {
		slices.SortFunc(out, func(a, b clientView) int {
			var cmp int
			switch sortBy {
			case "name":
				cmp = strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
			case "kind":
				cmp = strings.Compare(string(a.Kind), string(b.Kind))
			default:
				cmp = a.CreatedAt.Compare(b.CreatedAt)
			}
			if cmp == 0 {
				cmp = strings.Compare(a.ID, b.ID)
			}
			if sortDir == "desc" {
				return -cmp
			}
			return cmp
		})
	}
	return slicePage(c, out), nil
}

func (c *request) clientPermissions(scope string, perms []string) error {
	for _, p := range perms {
		if !c.realm.System && (!policy.PatternCoversAny(c.realm.Boundary, p) || c.rt.Policy.IsPlatformReserved(p)) {
			return iam.ErrForbidden
		}
	}
	return c.rt.Policy.CheckAntiEscalationStrict(c.ctx, c.tx, c.actor, scope, perms)
}

// Mutation and secret rotation may grant effective control of an existing
// workload. Authorize its retained capabilities as well as requested additions.
func (c *request) currentClientAuthority() error {
	v, err := c.tx.GetClient(c.ctx, c.realm.ID, c.id)
	if err != nil {
		return err
	}
	if err := c.clientPermissions(c.realm.RootScopeID, v.AllowedPermissions); err != nil {
		return err
	}
	if grant := v.ClientCredentials; grant != nil {
		scope := grant.ScopeID
		if scope == "" {
			scope = c.realm.RootScopeID
		}
		if _, err := c.scope(scope); err != nil {
			return err
		}
		if err := c.require("client:apps.write", scope); err != nil {
			return err
		}
		return c.clientPermissions(scope, grant.Permissions)
	}
	return nil
}

type clientInput struct {
	Name        *string       `json:"name"`
	Kind        id.ClientKind `json:"kind"`
	Enabled     *bool         `json:"enabled"`
	Redirects   []string      `json:"redirect_uris"`
	Permissions []string      `json:"allowed_permissions"`
	Workload    *string       `json:"workload_spiffe_uri"`
}

func (c *request) createClient() (any, error) {
	var in clientInput
	if err := c.decode(&in); err != nil || in.Name == nil || in.Kind == "" {
		return nil, domain.ErrInvalid
	}
	if err := c.clientPermissions(c.realm.RootScopeID, in.Permissions); err != nil {
		return nil, err
	}
	spec := id.ClientSpec{RealmID: c.realm.ID, Name: *in.Name, Enabled: in.Enabled, Kind: in.Kind, RedirectURIs: in.Redirects, AllowedPermissions: in.Permissions}
	if in.Workload != nil {
		spec.WorkloadSPIFFEURI = *in.Workload
	}
	spec.RequirePKCE = spec.Kind == id.ClientKindSPA || spec.Kind == id.ClientKindWeb
	v, secret, err := c.rt.Identity.Clients().CreateClientOnTx(c.ctx, c.tx, spec)
	if err != nil {
		return nil, err
	}
	c.event.ResourceID = v.ID
	out := publicClient(v)
	out.Secret = secret
	return out, nil
}

func (c *request) updateClient() (any, error) {
	var in clientInput
	if err := c.decode(&in); err != nil || in.Kind != "" {
		return nil, domain.ErrInvalid
	}
	if err := c.clientPermissions(c.realm.RootScopeID, in.Permissions); err != nil {
		return nil, err
	}
	if err := c.currentClientAuthority(); err != nil {
		return nil, err
	}
	_, v, err := c.rt.Identity.Clients().UpdateClientOnTx(c.ctx, c.tx, c.realm.ID, c.id, iam.ClientPatch{
		Name: in.Name, Enabled: in.Enabled, RedirectURIs: in.Redirects, AllowedPermissions: in.Permissions, WorkloadSPIFFEURI: in.Workload,
	})
	return publicClient(v), err
}

func (c *request) deleteClient() (any, error) {
	_, err := c.rt.Identity.Clients().DeleteClientOnTx(c.ctx, c.tx, c.realm.ID, c.id)
	return nil, err
}

func (c *request) rotateClientSecret() (any, error) {
	if err := c.stepUp(RotateSecretAction); err != nil {
		return nil, err
	}
	if err := c.currentClientAuthority(); err != nil {
		return nil, err
	}
	_, secret, err := c.rt.Identity.Clients().RotateSecretOnTx(c.ctx, c.tx, c.realm.ID, c.id)
	if err != nil {
		return nil, err
	}
	return map[string]string{"client_secret": secret}, nil
}

func (c *request) listIdPPresets() (any, error) {
	return pagex.NewPage(c.rt.Identity.IdPs().ProviderCatalog()), nil
}

func publicProvider(p id.IdentityProvider) map[string]any {
	pub := p.PublicConfig
	out := map[string]any{"id": p.ID, "name": p.Name, "kind": p.Kind, "preset": p.Kind, "enabled": p.Enabled, "auto_register": p.AutoRegister,
		"default_role_ids": p.DefaultRoleIDs, "has_secret": pub["has_secret"] == "true" || pub["has_bind_password"] == "true" || pub["has_api_key"] == "true"}
	for _, k := range []string{"client_id", "redirect_url", "tenant", "host", "domain", "policy", "auth_url", "token_url", "user_info_url", "jwks_url", "base_dn", "user_filter"} {
		if pub[k] != "" {
			out[k] = pub[k]
		}
	}
	if dn := pub["bind_dn"]; dn != "" {
		out["bind_dn"] = dn
		out["public_config"] = map[string]string{"bind_dn": dn}
	}
	if pub["issuer"] != "" {
		out["issuer_url"] = pub["issuer"]
	}
	if pub["scopes"] != "" {
		out["scopes"] = strings.Fields(pub["scopes"])
	}
	if pub["allowed_domains"] != "" {
		out["allowed_domains"] = strings.Split(pub["allowed_domains"], ",")
	}
	return out
}

func (c *request) listIdPs() (any, error) {
	qLower := strings.ToLower(strings.TrimSpace(c.query.Get("q")))
	kindFilter := strings.ToLower(strings.TrimSpace(c.query.Get("kind")))
	enabledFilter, err := parseBoolParam(c.query, "enabled")
	if err != nil {
		return nil, err
	}
	hasSort := c.query.Get("sort") != "" || c.query.Get("sort_by") != "" || c.query.Get("sort_dir") != ""
	sortBy, sortDir, err := parseSort(c.query, "name", "asc", "name", "kind", "id")
	if err != nil {
		return nil, err
	}
	list, err := c.tx.ListIdentityProviders(c.ctx, c.realm.ID)
	if err != nil {
		return nil, err
	}
	filtered := make([]id.IdentityProvider, 0, len(list))
	for _, p := range list {
		if kindFilter != "" && strings.ToLower(string(p.Kind)) != kindFilter {
			continue
		}
		if enabledFilter != nil && p.Enabled != *enabledFilter {
			continue
		}
		if qLower != "" {
			hay := strings.ToLower(strings.Join([]string{p.ID, p.Name, string(p.Kind)}, " "))
			if !strings.Contains(hay, qLower) {
				continue
			}
		}
		filtered = append(filtered, p)
	}
	if hasSort {
		slices.SortFunc(filtered, func(a, b id.IdentityProvider) int {
			var cmp int
			switch sortBy {
			case "kind":
				cmp = strings.Compare(string(a.Kind), string(b.Kind))
			case "id":
				cmp = strings.Compare(a.ID, b.ID)
			default:
				cmp = strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
			}
			if cmp == 0 {
				cmp = strings.Compare(a.ID, b.ID)
			}
			if sortDir == "desc" {
				return -cmp
			}
			return cmp
		})
	}
	out := make([]map[string]any, 0, len(filtered))
	for _, p := range filtered {
		out = append(out, publicProvider(p))
	}
	return slicePage(c, out), nil
}

// idpProbe contains a privately captured configuration and is never returned on the wire.
type idpProbe struct{ provider id.IdentityProvider }

func (c *request) testIdP() (any, error) {
	idp, err := c.tx.GetIdentityProvider(c.ctx, c.realm.ID, strings.ToLower(strings.TrimSpace(c.id)))
	if errors.Is(err, domain.ErrNotFound) {
		return nil, iam.ErrIdPNotFound
	}
	if err != nil {
		return nil, err
	}
	return idpProbe{provider: idp}, nil
}

type providerConfig struct {
	iam.OAuthIdPConfig
	BaseDN       string `json:"base_dn"`
	BindDN       string `json:"bind_dn"`
	BindPassword string `json:"bind_password"`
	UserFilter   string `json:"user_filter"`
}

type providerInput struct {
	providerConfig
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	Kind         id.IdPKind      `json:"kind"`
	Preset       id.IdPKind      `json:"preset"`
	IssuerURL    string          `json:"issuer_url"`
	Enabled      bool            `json:"enabled"`
	AutoRegister bool            `json:"auto_register"`
	DefaultRoles []string        `json:"default_role_ids"`
	Config       *providerConfig `json:"config"`
}

func (c *request) saveIdP() (any, error) {
	var in providerInput
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	if in.Kind != "" && in.Preset != "" && in.Preset != in.Kind {
		return nil, domain.ErrInvalid
	}
	if in.Kind == "" {
		in.Kind = in.Preset
	}
	if c.id != "" {
		if in.ID != "" && in.ID != c.id {
			return nil, domain.ErrInvalid
		}
		in.ID = c.id
	}
	if in.ID == "" {
		in.ID = string(in.Kind)
	}
	in.ID = strings.ToLower(strings.TrimSpace(in.ID))
	svc := c.rt.Identity.IdPs()
	ldapCfg := ldap.DefaultConfig()
	ldapCfg.Port, ldapCfg.UseTLS = 636, true
	existing, err := c.tx.GetIdentityProvider(c.ctx, c.realm.ID, in.ID)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return nil, err
	}
	var storedIssuer string
	if err == nil {
		// The plugin may PATCH just enabled/name. Start with the saved nonsecret
		// configuration, but never inject old credentials into new endpoints:
		// the SDK exclusively owns secret retention and rebind validation.
		if in.Kind != "" && in.Kind != existing.Kind {
			return nil, domain.ErrInvalid
		}
		var base providerConfig
		if existing.Kind == id.IdPKindLDAP {
			ldapCfg, err = svc.DecryptLDAPConfig(existing)
			ldapCfg.BindPassword = ""
			base.Host, base.BaseDN, base.BindDN, base.UserFilter = ldapCfg.Host, ldapCfg.BaseDN, ldapCfg.BindDN, ldapCfg.UserFilter
		} else {
			base.OAuthIdPConfig, err = svc.DecryptOAuthConfig(existing)
			storedIssuer = base.Issuer
			base.ClientSecret, base.APIKey = "", ""
		}
		if err != nil {
			return nil, err
		}
		patch := providerInput{ID: in.ID, Kind: existing.Kind, Name: existing.Name, Enabled: existing.Enabled,
			AutoRegister: existing.AutoRegister, DefaultRoles: existing.DefaultRoleIDs, providerConfig: base}
		if in.Config != nil {
			patch.Config = &base
		}
		if err := c.decode(&patch); err != nil {
			return nil, err
		}
		patch.ID, patch.Kind = in.ID, existing.Kind
		in = patch
	}
	if in.Kind == "" {
		return nil, domain.ErrInvalid
	}
	if err := c.validateDefaults(c.realm, in.DefaultRoles); err != nil {
		return nil, err
	}
	cfg := in.providerConfig
	if in.Config != nil {
		cfg = *in.Config
	}
	if in.IssuerURL != "" && (in.Config == nil || cfg.Issuer == "") {
		cfg.Issuer = in.IssuerURL
	}
	// The read DTO also reports an OAuth preset's inferred issuer. Echoing
	// that projection back from a form must not turn it into an override.
	if existing.ID != "" && storedIssuer == "" && cfg.Issuer == existing.PublicConfig["issuer"] {
		cfg.Issuer = ""
	}
	var p id.IdentityProvider
	if in.Kind == id.IdPKindLDAP {
		conf := ldapCfg
		conf.Host = cfg.Host
		conf.BaseDN, conf.BindDN, conf.BindPassword = cfg.BaseDN, cfg.BindDN, cfg.BindPassword
		if cfg.UserFilter != "" {
			conf.UserFilter = cfg.UserFilter
		}
		p, err = svc.UpsertLDAPProviderOnTx(c.ctx, c.tx, c.realm.ID, iam.LDAPIdPInput{ID: in.ID, Name: in.Name, Enabled: in.Enabled, AutoRegister: in.AutoRegister, DefaultRoleIDs: in.DefaultRoles, Config: conf})
	} else {
		p, err = svc.UpsertOAuthProviderOnTx(c.ctx, c.tx, c.realm.ID, iam.OAuthIdPInput{ID: in.ID, Kind: in.Kind, Name: in.Name,
			Enabled: in.Enabled, AutoRegister: in.AutoRegister, DefaultRoleIDs: in.DefaultRoles, Config: cfg.OAuthIdPConfig})
	}
	if err != nil {
		return nil, err
	}
	c.event.ResourceID = p.ID
	return publicProvider(p), nil
}

func (c *request) deleteIdP() (any, error) {
	_, err := c.rt.Identity.IdPs().DeleteOnTx(c.ctx, c.tx, c.realm.ID, c.id)
	return nil, err
}
