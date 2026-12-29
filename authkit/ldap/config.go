package ldap

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const (
	defaultUserFilter = "(|(mail=%s)(uid=%s)(sAMAccountName=%s))"
	defaultEmailAttr  = "mail"
	defaultNameAttr   = "cn"
	defaultGroupAttr  = "memberOf"

	maxFilterLength      = 4096
	maxFilterDepth       = 32
	maxGroupSearchResult = 256
	maxBERPacketBytes    = 1 << 20 // 1 MiB per packet
	maxSearchPackets     = 1024
	maxSearchTotalBytes  = 2 << 20 // 2 MiB cumulative search payload
)

var (
	// ErrDisabled is returned when Authenticate is called with Config.Enabled == false.
	ErrDisabled = errors.New("ldap: authentication is disabled")
	// ErrInvalidConfig is returned when Config fails validation.
	ErrInvalidConfig = errors.New("ldap: invalid configuration")
	// ErrInvalidCredentials is returned when LDAP simple bind rejects the user password or input is empty.
	ErrInvalidCredentials = errors.New("ldap: invalid credentials")
	// ErrAmbiguousUser is returned when a user search matches more than one directory entry.
	ErrAmbiguousUser = errors.New("ldap: multiple matching entries")
	// ErrUserNotFound is returned when a user search returns zero entries.
	ErrUserNotFound = errors.New("ldap: user not found")

	validAttribute = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9-]*$`)
)

// Config defines connection, TLS, bind, search, and attribute mapping parameters for LDAPv3 / AD.
type Config struct {
	Enabled            bool        `json:"enabled"`
	Host               string      `json:"host"`
	Port               int         `json:"port"`
	UseTLS             bool        `json:"use_tls"`
	StartTLS           bool        `json:"start_tls"`
	InsecureSkipVerify bool        `json:"insecure_skip_verify"`
	BaseDN             string      `json:"base_dn"`
	BindDN             string      `json:"bind_dn"`
	BindPassword       string      `json:"bind_password,omitempty"`
	UserFilter         string      `json:"user_filter"`
	EmailAttr          string      `json:"email_attr"`
	NameAttr           string      `json:"name_attr"`
	GroupAttr          string      `json:"group_attr,omitempty"`
	GroupBaseDN        string      `json:"group_base_dn,omitempty"`
	GroupFilter        string      `json:"group_filter,omitempty"`
	TLSConfig          *tls.Config `json:"-"`
	AllowLoopback      bool        `json:"-"` // test/local-only opt-in; never serialized from untrusted JSON
}

// DefaultConfig returns sensible baseline LDAPv3 / Active Directory settings.
func DefaultConfig() Config {
	return Config{
		Enabled:    false,
		Port:       389,
		UserFilter: defaultUserFilter,
		EmailAttr:  defaultEmailAttr,
		NameAttr:   defaultNameAttr,
		GroupAttr:  defaultGroupAttr,
	}
}

// Normalized returns a copy of c with trimmed fields and default ports/attributes filled in.
func (c Config) Normalized() Config {
	out := c
	out.Host = strings.ToLower(strings.TrimSpace(out.Host))
	out.BaseDN = strings.TrimSpace(out.BaseDN)
	out.BindDN = strings.TrimSpace(out.BindDN)
	out.GroupBaseDN = strings.TrimSpace(out.GroupBaseDN)
	out.GroupFilter = strings.TrimSpace(out.GroupFilter)
	if out.Port <= 0 {
		if out.UseTLS {
			out.Port = 636
		} else {
			out.Port = 389
		}
	}
	if strings.TrimSpace(out.UserFilter) == "" {
		out.UserFilter = defaultUserFilter
	} else {
		out.UserFilter = strings.TrimSpace(out.UserFilter)
	}
	if strings.TrimSpace(out.EmailAttr) == "" {
		out.EmailAttr = defaultEmailAttr
	} else {
		out.EmailAttr = strings.TrimSpace(out.EmailAttr)
	}
	if strings.TrimSpace(out.NameAttr) == "" {
		out.NameAttr = defaultNameAttr
	} else {
		out.NameAttr = strings.TrimSpace(out.NameAttr)
	}
	if strings.TrimSpace(out.GroupAttr) == "" {
		out.GroupAttr = defaultGroupAttr
	} else {
		out.GroupAttr = strings.TrimSpace(out.GroupAttr)
	}
	return out
}

// Issuer binds an identity to the directory endpoint and search base.
// The resulting value always fits within 255 bytes even for very long base DNs.
func (c Config) Issuer() string {
	c = c.Normalized()
	u := url.URL{Scheme: "ldap", Host: net.JoinHostPort(c.Host, strconv.Itoa(c.Port)), Path: "/" + c.BaseDN}
	if c.UseTLS {
		u.Scheme = "ldaps"
	}
	return boundedIdentity("ldap:", u.String())
}

func boundedIdentity(prefix, s string) string {
	if len(s) <= 255 {
		return s
	}
	hash := sha256.Sum256([]byte(s))
	return prefix + "sha256:" + hex.EncodeToString(hash[:])
}

// Validate checks host/port, TLS policy, bind credentials, attributes, and filter syntax.
func (c Config) Validate() error {
	c = c.Normalized()
	if c.Host == "" || strings.ContainsAny(c.Host, " /?#@") || c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("%w: invalid host or port", ErrInvalidConfig)
	}
	if c.UseTLS && c.StartTLS {
		return fmt.Errorf("%w: choose LDAPS or StartTLS, not both", ErrInvalidConfig)
	}
	// Plain LDAP or InsecureSkipVerify is only allowed on a literal loopback address
	// (e.g. a local authenticated tunnel or in-process test directory).
	ip, _ := netip.ParseAddr(c.Host)
	insecureTLS := c.InsecureSkipVerify || (c.TLSConfig != nil && c.TLSConfig.InsecureSkipVerify)
	if !ip.Unmap().IsLoopback() && ((!c.UseTLS && !c.StartTLS) || insecureTLS) {
		return fmt.Errorf("%w: verified LDAPS or StartTLS is required for non-loopback hosts", ErrInvalidConfig)
	}
	if (c.BindDN == "") != (c.BindPassword == "") {
		return fmt.Errorf("%w: service bind_dn and bind_password must be configured together", ErrInvalidConfig)
	}
	if !validAttribute.MatchString(c.NameAttr) || !validAttribute.MatchString(c.EmailAttr) || !validAttribute.MatchString(c.GroupAttr) {
		return fmt.Errorf("%w: invalid LDAP attribute name", ErrInvalidConfig)
	}
	if len(c.UserFilter) > maxFilterLength || !strings.Contains(c.UserFilter, "%s") {
		return fmt.Errorf("%w: invalid user_filter", ErrInvalidConfig)
	}
	if _, err := EncodeFilter(strings.ReplaceAll(c.UserFilter, "%s", "test")); err != nil {
		return fmt.Errorf("%w: invalid user_filter syntax: %v", ErrInvalidConfig, err)
	}
	if c.GroupFilter != "" {
		if len(c.GroupFilter) > maxFilterLength || !strings.Contains(c.GroupFilter, "%s") {
			return fmt.Errorf("%w: invalid group_filter", ErrInvalidConfig)
		}
		if _, err := EncodeFilter(strings.ReplaceAll(c.GroupFilter, "%s", "cn=test")); err != nil {
			return fmt.Errorf("%w: invalid group_filter syntax: %v", ErrInvalidConfig, err)
		}
	}
	return nil
}

// UserInfo is the verified directory identity returned by Authenticate.
type UserInfo struct {
	Subject string   `json:"subject"`
	DN      string   `json:"dn"`
	Email   string   `json:"email"`
	Name    string   `json:"name"`
	Groups  []string `json:"groups,omitempty"`
}

// Client is a stateless LDAPv3 authenticator bound to a validated Config.
type Client struct {
	cfg Config
}

// NewClient validates cfg and returns a Client.
func NewClient(cfg Config) (*Client, error) {
	norm := cfg.Normalized()
	if err := norm.Validate(); err != nil {
		return nil, err
	}
	return &Client{cfg: norm}, nil
}

// Config returns the normalized configuration (with BindPassword cleared).
func (cl *Client) Config() Config {
	out := cl.cfg
	out.BindPassword = ""
	return out
}

func (cl *Client) TestConnection(ctx context.Context) error {
	return TestConnection(ctx, cl.cfg)
}

// Authenticate verifies identifier/password via LDAP search + Simple Bind and extracts group DNs.
func (cl *Client) Authenticate(ctx context.Context, identifier, password string) (UserInfo, error) {
	return Authenticate(ctx, cl.cfg, identifier, password)
}
