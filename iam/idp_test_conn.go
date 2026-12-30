package iam

import (
	"context"
	"strings"
	"time"

	"github.com/fastabc/fastiam/authkit/oauth2"
	oauth2catalog "github.com/fastabc/fastiam/authkit/oauth2/catalog"
	domainid "github.com/fastabc/fastiam/domain/identity"
)

// IdPTestResult reports connectivity and configuration validation for an IdentityProvider.
type IdPTestResult struct {
	OK        bool              `json:"ok"`
	Protocol  string            `json:"protocol"`
	Issuer    string            `json:"issuer,omitempty"`
	Endpoints map[string]string `json:"endpoints,omitempty"`
	LatencyMS int64             `json:"latency_ms"`
	Message   string            `json:"message,omitempty"`
	Error     string            `json:"error,omitempty"`
}

// ProviderCatalog returns all OAuth2/OIDC provider descriptors plus the enterprise LDAP descriptor.
func (s *IdPService) ProviderCatalog() []oauth2catalog.PresetDescriptor {
	all := s.OAuthProviderCatalog()
	all = append(all, oauth2catalog.PresetDescriptor{
		Kind:        string(domainid.IdPKindLDAP),
		DisplayName: "LDAP / Active Directory",
		Category:    "enterprise",
		Order:       920,
		Protocol:    "ldap",
		Summary:     "Enterprise LDAPv3 / Active Directory directory bind and authentication.",
		SummaryZH:   "企业 LDAPv3 / Active Directory 目录认证集成。",
		SetupSteps: []string{
			"Provide the LDAPS host, Base DN, and read-only service Bind DN credentials.",
			"Configure the user search filter matching email or username attributes.",
			"Run Test Connection to verify TLS handshake and service bind before enabling.",
		},
		SetupStepsZH: []string{
			"填写 LDAPS 主机地址、Base DN 以及只读服务账号 Bind DN 凭据。",
			"配置匹配邮箱或用户名的用户搜索过滤器（User Filter）。",
			"启用前点击连通性测试以验证 TLS 握手与服务账号绑定。",
		},
		Fields: []oauth2catalog.ConfigFieldDescriptor{
			{Key: "host", Label: "LDAP Host", LabelZH: "LDAP 主机", Type: "string", Required: true, Placeholder: "ldaps.corp.example.com", Description: "LDAP server hostname.", DescriptionZH: "LDAP 服务器主机名。"},
			{Key: "base_dn", Label: "Base DN", LabelZH: "基础 DN (Base DN)", Type: "string", Required: true, Placeholder: "dc=corp,dc=example,dc=com", Description: "Base Distinguished Name for user search.", DescriptionZH: "用户搜索的基础 DN。"},
			{Key: "bind_dn", Label: "Bind DN", LabelZH: "绑定 DN (Bind DN)", Type: "string", Required: false, Placeholder: "cn=readonly,dc=corp,dc=example,dc=com", Description: "Optional service account DN for directory lookup.", DescriptionZH: "可选：用于目录查询的服务账号 DN。"},
			{Key: "bind_password", Label: "Bind Password", LabelZH: "绑定密码", Type: "secret", Required: false, Secret: true, Placeholder: "••••••••", Description: "Service account bind password.", DescriptionZH: "服务账号绑定密码。"},
			{Key: "user_filter", Label: "User Filter", LabelZH: "用户过滤器", Type: "string", Advanced: true, DefaultValue: "(|(mail=%s)(uid=%s))", Placeholder: "(|(mail=%s)(uid=%s))", Description: "LDAP search filter with %s placeholder.", DescriptionZH: "包含 %s 占位符的 LDAP 用户搜索过滤器。"},
		},
	})
	return all
}

// TestProvider validates configuration and probes upstream connectivity (OIDC discovery or LDAP bind)
// for a persisted IdentityProvider without exposing secrets.
func (s *IdPService) TestProvider(ctx context.Context, idp domainid.IdentityProvider, oauthCl *oauth2.Client) IdPTestResult {
	start := time.Now()
	testCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	if idp.Kind == domainid.IdPKindLDAP {
		cfg, err := s.DecryptLDAPConfig(idp)
		if err != nil {
			return IdPTestResult{OK: false, Protocol: "ldap", LatencyMS: time.Since(start).Milliseconds(), Error: "invalid ldap configuration"}
		}
		if err := s.TestLDAPConfig(testCtx, cfg); err != nil {
			return IdPTestResult{OK: false, Protocol: "ldap", LatencyMS: time.Since(start).Milliseconds(), Error: err.Error()}
		}
		return IdPTestResult{
			OK:        true,
			Protocol:  "ldap",
			Endpoints: map[string]string{"host": cfg.Host, "base_dn": cfg.BaseDN},
			LatencyMS: time.Since(start).Milliseconds(),
			Message:   "LDAP bind succeeded",
		}
	}

	cfg, err := s.DecryptOAuthConfig(idp)
	if err != nil {
		return IdPTestResult{OK: false, Protocol: "oauth2", LatencyMS: time.Since(start).Milliseconds(), Error: "invalid oauth configuration"}
	}
	prov, err := s.buildOAuthProvider(idp, cfg)
	if err != nil {
		return IdPTestResult{OK: false, Protocol: "oauth2", LatencyMS: time.Since(start).Milliseconds(), Error: err.Error()}
	}
	proto := "oauth2"
	if desc, ok := oauth2catalog.LookupPresetDescriptor(string(idp.Kind)); ok && desc.Protocol != "" {
		proto = desc.Protocol
	}
	issuer := strings.TrimSpace(cfg.Issuer)
	if issuer == "" {
		issuer = strings.TrimSpace(prov.Issuer())
	}
	endpoints := map[string]string{}
	if v := strings.TrimSpace(cfg.AuthURL); v != "" {
		endpoints["auth_url"] = v
	}
	if v := strings.TrimSpace(cfg.TokenURL); v != "" {
		endpoints["token_url"] = v
	}
	if v := strings.TrimSpace(cfg.UserInfoURL); v != "" {
		endpoints["user_info_url"] = v
	}
	if v := strings.TrimSpace(cfg.JWKSURL); v != "" {
		endpoints["jwks_url"] = v
	}

	if proto == "oidc" && issuer != "" && oauthCl != nil {
		doc, discErr := oauthCl.DiscoverOIDC(testCtx, issuer)
		if discErr != nil {
			return IdPTestResult{
				OK:        false,
				Protocol:  proto,
				Issuer:    issuer,
				Endpoints: endpoints,
				LatencyMS: time.Since(start).Milliseconds(),
				Error:     discErr.Error(),
			}
		}
		if doc.AuthorizationEndpoint != "" {
			endpoints["auth_url"] = doc.AuthorizationEndpoint
		}
		if doc.TokenEndpoint != "" {
			endpoints["token_url"] = doc.TokenEndpoint
		}
		if doc.UserInfoEndpoint != "" {
			endpoints["user_info_url"] = doc.UserInfoEndpoint
		}
		if doc.JWKSURI != "" {
			endpoints["jwks_url"] = doc.JWKSURI
		}
		return IdPTestResult{
			OK:        true,
			Protocol:  proto,
			Issuer:    doc.Issuer,
			Endpoints: endpoints,
			LatencyMS: time.Since(start).Milliseconds(),
			Message:   "OIDC discovery succeeded",
		}
	}

	return IdPTestResult{
		OK:        true,
		Protocol:  proto,
		Issuer:    issuer,
		Endpoints: endpoints,
		LatencyMS: time.Since(start).Milliseconds(),
		Message:   "OAuth provider configuration valid",
	}
}
