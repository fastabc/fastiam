package ldap

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fastabc/fastkit/errx"
	"github.com/fastabc/fastkit/iox"
	"github.com/fastabc/fastkit/netx/ssrf"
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

// TestConnection verifies TCP/TLS connectivity and optional service BindDN authentication.
func (cl *Client) TestConnection(ctx context.Context) error {
	return TestConnection(ctx, cl.cfg)
}

// Authenticate verifies identifier/password via LDAP search + Simple Bind and extracts group DNs.
func (cl *Client) Authenticate(ctx context.Context, identifier, password string) (UserInfo, error) {
	return Authenticate(ctx, cl.cfg, identifier, password)
}

// TestConnection verifies TCP/TLS connectivity and optional service BindDN authentication.
func TestConnection(ctx context.Context, cfg Config) error {
	cfg = cfg.Normalized()
	if err := cfg.Validate(); err != nil {
		return err
	}
	conn, err := dial(ctx, cfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	if cfg.BindDN != "" {
		if err := conn.simpleBind(cfg.BindDN, cfg.BindPassword); err != nil {
			return fmt.Errorf("ldap: service bind failed: %w", err)
		}
	}
	return nil
}

// Authenticate searches for a unique user by identifier (with RFC 4515 filter escaping),
// verifies their password via LDAP Simple Bind, and extracts user attributes and group DNs.
func Authenticate(ctx context.Context, cfg Config, identifier, password string) (UserInfo, error) {
	cfg = cfg.Normalized()
	if !cfg.Enabled {
		return UserInfo{}, ErrDisabled
	}
	if err := cfg.Validate(); err != nil {
		return UserInfo{}, err
	}
	ident := strings.TrimSpace(identifier)
	if ident == "" || len(ident) > 512 || password == "" {
		return UserInfo{}, ErrInvalidCredentials
	}
	conn, err := dial(ctx, cfg)
	if err != nil {
		return UserInfo{}, err
	}
	defer conn.Close()

	if cfg.BindDN != "" {
		if err := conn.simpleBind(cfg.BindDN, cfg.BindPassword); err != nil {
			return UserInfo{}, fmt.Errorf("ldap: service bind failed: %w", err)
		}
	}

	escaped := EscapeFilterValue(ident)
	filterStr := strings.ReplaceAll(cfg.UserFilter, "%s", escaped)
	searchAttrs := []string{cfg.EmailAttr, cfg.NameAttr, cfg.GroupAttr, "entryUUID", "objectGUID"}
	entries, err := conn.search(cfg.BaseDN, filterStr, searchAttrs, 1)
	if err != nil {
		return UserInfo{}, err
	}
	if len(entries) == 0 {
		return UserInfo{}, ErrUserNotFound
	}
	if len(entries) != 1 {
		return UserInfo{}, ErrAmbiguousUser
	}
	entry := entries[0]
	if strings.TrimSpace(entry.dn) == "" {
		return UserInfo{}, ErrUserNotFound
	}
	if err := conn.simpleBind(entry.dn, password); err != nil {
		return UserInfo{}, ErrInvalidCredentials
	}

	groups := collectGroups(entry.attrValues(cfg.GroupAttr), nil)
	if cfg.GroupFilter != "" {
		// Restore service bind if configured so secondary group search uses directory read credentials.
		if cfg.BindDN != "" {
			if err := conn.simpleBind(cfg.BindDN, cfg.BindPassword); err != nil {
				return UserInfo{}, fmt.Errorf("ldap: service rebind for group search failed: %w", err)
			}
		}
		groupBase := cfg.GroupBaseDN
		if groupBase == "" {
			groupBase = cfg.BaseDN
		}
		groupFilter := strings.ReplaceAll(cfg.GroupFilter, "%s", EscapeFilterValue(entry.dn))
		groupEntries, err := conn.search(groupBase, groupFilter, []string{"cn"}, maxGroupSearchResult)
		if err != nil {
			return UserInfo{}, fmt.Errorf("ldap: group search failed: %w", err)
		}
		extra := make([]string, 0, len(groupEntries))
		for _, ge := range groupEntries {
			if dn := strings.TrimSpace(ge.dn); dn != "" {
				extra = append(extra, dn)
			}
		}
		groups = collectGroups(groups, extra)
	}

	email := strings.TrimSpace(entry.attr(cfg.EmailAttr))
	subject := boundedIdentity("dn:", "dn:"+entry.dn)
	if guid := entry.attr("objectGUID"); guid != "" {
		subject = "guid:" + hex.EncodeToString([]byte(guid))
	} else if uuid := strings.TrimSpace(entry.attr("entryUUID")); uuid != "" {
		subject = "uuid:" + strings.ToLower(uuid)
	}
	if len(subject) > 255 || len(email) > 255 {
		return UserInfo{}, ErrInvalidCredentials
	}
	name := strings.TrimSpace(entry.attr(cfg.NameAttr))
	if name == "" {
		if at := strings.Index(email, "@"); at > 0 {
			name = email[:at]
		} else {
			name = ident
		}
	}
	return UserInfo{
		Subject: subject,
		DN:      entry.dn,
		Email:   strings.ToLower(email),
		Name:    name,
		Groups:  groups,
	}, nil
}

func collectGroups(primary, extra []string) []string {
	if len(primary) == 0 && len(extra) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(primary)+len(extra))
	out := make([]string, 0, len(primary)+len(extra))
	for _, list := range [][]string{primary, extra} {
		for _, raw := range list {
			dn := strings.TrimSpace(raw)
			if dn == "" {
				continue
			}
			key := strings.ToLower(dn)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, dn)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// --- Minimal RFC 4511 LDAPv3 BER Client (Pure Go Stdlib) ---

type clientConn struct {
	raw   net.Conn
	r     *bufio.Reader
	msgID int
}

func buildTLSConfig(cfg Config) *tls.Config {
	var tc *tls.Config
	if cfg.TLSConfig != nil {
		tc = cfg.TLSConfig.Clone()
	} else {
		tc = &tls.Config{}
	}
	if tc.MinVersion < tls.VersionTLS12 {
		tc.MinVersion = tls.VersionTLS12
	}
	if tc.ServerName == "" {
		tc.ServerName = cfg.Host
	}
	if cfg.InsecureSkipVerify {
		tc.InsecureSkipVerify = true
	}
	return tc
}

func dial(ctx context.Context, cfg Config) (*clientConn, error) {
	addr := net.JoinHostPort(strings.TrimSpace(cfg.Host), strconv.Itoa(cfg.Port))
	safeDialer := ssrf.NewDialer(ssrf.Policy{
		AllowPrivateIPs: true,
		AllowLoopback:   cfg.AllowLoopback,
		DialTimeout:     8 * time.Second,
	})
	raw, err := safeDialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		if errors.Is(err, ssrf.ErrBlockedDestination) {
			return nil, errx.SafeError("ldap: destination blocked by SSRF policy", err)
		}
		return nil, errx.SafeError("ldap: failed to connect to directory server", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := raw.SetDeadline(deadline); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if cfg.UseTLS {
		tlsConn := tls.Client(raw, buildTLSConfig(cfg))
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, errx.SafeError("ldap: TLS handshake failed", err)
		}
		raw = tlsConn
	}
	c := &clientConn{raw: raw, r: bufio.NewReader(raw)}
	if !cfg.UseTLS && cfg.StartTLS {
		if err := c.startTLS(ctx, cfg); err != nil {
			_ = raw.Close()
			return nil, err
		}
	}
	return c, nil
}

func (c *clientConn) Close() error { return c.raw.Close() }

func (c *clientConn) nextID() int {
	c.msgID++
	return c.msgID
}

func (c *clientConn) startTLS(ctx context.Context, cfg Config) error {
	// ExtendedRequest [APPLICATION 23] with StartTLS OID 1.3.6.1.4.1.1466.20037
	req := berWrap(0x77, berWrap(0x80, []byte("1.3.6.1.4.1.1466.20037")))
	if err := c.writeMessage(c.nextID(), req); err != nil {
		return err
	}
	opTag, body, err := c.readMessage()
	if err != nil {
		return err
	}
	if opTag != 0x78 {
		return fmt.Errorf("ldap: unexpected startTLS response tag 0x%x", opTag)
	}
	if code, msg := parseLDAPResult(body); code != 0 {
		return errx.SafeError("ldap: startTLS failed", fmt.Errorf("ldap: startTLS failed (%d): %s", code, msg))
	}
	if c.r.Buffered() != 0 {
		return errors.New("ldap: unexpected plaintext bytes buffered before StartTLS upgrade")
	}
	tlsConn := tls.Client(c.raw, buildTLSConfig(cfg))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return errx.SafeError("ldap: startTLS handshake failed", err)
	}
	c.raw = tlsConn
	c.r = bufio.NewReader(tlsConn)
	return nil
}

func (c *clientConn) simpleBind(dn, password string) error {
	var buf bytes.Buffer
	buf.Write(berInteger(3))                   // version = 3
	buf.Write(berOctetString(dn))              // name
	buf.Write(berWrap(0x80, []byte(password))) // authentication simple [0]
	if err := c.writeMessage(c.nextID(), berWrap(0x60, buf.Bytes())); err != nil {
		return err
	}
	opTag, body, err := c.readMessage()
	if err != nil {
		return err
	}
	if opTag != 0x61 {
		return fmt.Errorf("ldap: unexpected bind response tag 0x%x", opTag)
	}
	if code, msg := parseLDAPResult(body); code != 0 {
		return fmt.Errorf("ldap: bind error %d: %s", code, msg)
	}
	return nil
}

type searchEntry struct {
	dn    string
	attrs map[string][]string
}

func (e searchEntry) attr(name string) string {
	vals := e.attrValues(name)
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

func (e searchEntry) attrValues(name string) []string {
	for k, vals := range e.attrs {
		if strings.EqualFold(k, name) {
			return vals
		}
	}
	return nil
}

func (c *clientConn) search(baseDN, filterStr string, attrs []string, maxEntries int) ([]searchEntry, error) {
	filterBER, err := EncodeFilter(filterStr)
	if err != nil {
		return nil, err
	}
	var attrBuf bytes.Buffer
	seenAttr := make(map[string]struct{}, len(attrs))
	for _, a := range attrs {
		trimmed := strings.TrimSpace(a)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		if _, dup := seenAttr[lower]; dup {
			continue
		}
		seenAttr[lower] = struct{}{}
		attrBuf.Write(berOctetString(trimmed))
	}

	sizeLimit := maxEntries
	if maxEntries == 1 {
		// Request up to 2 entries so ambiguity is explicitly detected instead of silently truncated.
		sizeLimit = 2
	}

	var req bytes.Buffer
	req.Write(berOctetString(baseDN))
	req.Write(berEnum(2)) // scope = wholeSubtree
	req.Write(berEnum(0)) // derefAliases = neverDerefAliases
	req.Write(berInteger(sizeLimit))
	req.Write(berInteger(10)) // timeLimit = 10s
	req.Write(berBool(false)) // typesOnly = false
	req.Write(filterBER)
	req.Write(berWrap(0x30, attrBuf.Bytes()))

	if err := c.writeMessage(c.nextID(), berWrap(0x63, req.Bytes())); err != nil {
		return nil, err
	}
	var out []searchEntry
	packets := 0
	totalBytes := 0
	for {
		packets++
		if packets > maxSearchPackets {
			return nil, errors.New("ldap: search response exceeded packet limit")
		}
		opTag, body, err := c.readMessage()
		if err != nil {
			return nil, err
		}
		totalBytes += len(body)
		if totalBytes > maxSearchTotalBytes {
			return nil, errors.New("ldap: search response exceeded byte limit")
		}
		switch opTag {
		case 0x64: // SearchResultEntry
			entry, err := parseSearchEntry(body)
			if err != nil {
				return nil, err
			}
			if maxEntries == 1 && len(out) > 0 {
				return nil, ErrAmbiguousUser
			}
			if len(out) < maxEntries {
				out = append(out, entry)
			}
		case 0x65: // SearchResultDone
			code, msg := parseLDAPResult(body)
			if code != 0 && !(maxEntries > 1 && code == 4) { // 4 = sizeLimitExceeded for multi-entry group search
				return nil, fmt.Errorf("ldap: search error %d: %s", code, msg)
			}
			return out, nil
		case 0x73: // SearchResultReference (ignore)
			continue
		default:
			return nil, fmt.Errorf("ldap: unexpected search response tag 0x%x", opTag)
		}
	}
}

func (c *clientConn) writeMessage(id int, protocolOp []byte) error {
	var body bytes.Buffer
	body.Write(berInteger(id))
	body.Write(protocolOp)
	_, err := c.raw.Write(berWrap(0x30, body.Bytes()))
	return err
}

func (c *clientConn) readMessage() (byte, []byte, error) {
	tag, payload, err := readBERPacket(c.r)
	if err != nil {
		return 0, nil, err
	}
	if tag != 0x30 {
		return 0, nil, fmt.Errorf("ldap: expected SEQUENCE (0x30), got 0x%x", tag)
	}
	br := bytes.NewReader(payload)
	idTag, id, err := readBERPacket(br)
	if err != nil || idTag != 0x02 || !bytes.Equal(id, encodeInt(c.msgID)) {
		return 0, nil, errors.New("ldap: invalid response message ID")
	}
	return readBERPacket(br)
}

func parseLDAPResult(body []byte) (int, string) {
	br := bytes.NewReader(body)
	tag, codeBytes, err := readBERPacket(br)
	if err != nil || tag != 0x0a || len(codeBytes) == 0 || len(codeBytes) > 4 {
		return -1, "invalid result"
	}
	code := decodeInt(codeBytes)
	if t, _, err := readBERPacket(br); err != nil || t != 0x04 {
		return -1, "invalid matched DN"
	}
	t, diagBytes, err := readBERPacket(br)
	if err != nil || t != 0x04 {
		return -1, "invalid result message"
	}
	return code, string(diagBytes)
}

func parseSearchEntry(body []byte) (searchEntry, error) {
	bad := errors.New("ldap: invalid search entry")
	br := bytes.NewReader(body)
	t, dnBytes, err := readBERPacket(br)
	if err != nil || t != 0x04 || len(dnBytes) == 0 {
		return searchEntry{}, bad
	}
	t, attrs, err := readBERPacket(br)
	if err != nil || t != 0x30 || br.Len() != 0 {
		return searchEntry{}, bad
	}
	entry := searchEntry{dn: string(dnBytes), attrs: make(map[string][]string)}
	ar := bytes.NewReader(attrs)
	for ar.Len() > 0 {
		t, attr, err := readBERPacket(ar)
		if err != nil || t != 0x30 {
			return searchEntry{}, bad
		}
		pr := bytes.NewReader(attr)
		t, name, err := readBERPacket(pr)
		if err != nil || t != 0x04 || len(name) == 0 {
			return searchEntry{}, bad
		}
		t, values, err := readBERPacket(pr)
		if err != nil || t != 0x31 || pr.Len() != 0 {
			return searchEntry{}, bad
		}
		key := strings.ToLower(string(name))
		if _, dup := entry.attrs[key]; dup {
			return searchEntry{}, bad
		}
		var vals []string
		vr := bytes.NewReader(values)
		for vr.Len() > 0 {
			t, v, err := readBERPacket(vr)
			if err != nil || t != 0x04 {
				return searchEntry{}, bad
			}
			vals = append(vals, string(v))
		}
		if (key == "objectguid" || key == "entryuuid") && len(vals) != 1 {
			return searchEntry{}, bad
		}
		entry.attrs[key] = vals
	}
	return entry, nil
}

// --- Filter Compiler (RFC 4515 subset: AND &, OR |, NOT !, present =*, equality =) ---

// EncodeFilter compiles an RFC 4515 search filter expression into RFC 4511 BER bytes.
func EncodeFilter(f string) ([]byte, error) {
	return compileFilter(f, 0)
}

func compileFilter(f string, depth int) ([]byte, error) {
	if depth >= maxFilterDepth {
		return nil, errors.New("ldap: filter too deeply nested")
	}
	f = strings.TrimSpace(f)
	if len(f) < 2 || f[0] != '(' || f[len(f)-1] != ')' {
		return nil, fmt.Errorf("ldap: invalid filter %q", f)
	}
	inner := strings.TrimSpace(f[1 : len(f)-1])
	if inner == "" {
		return nil, errors.New("ldap: empty filter")
	}
	switch inner[0] {
	case '&', '|':
		parts, err := splitSubFilters(inner[1:])
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		for _, p := range parts {
			enc, err := compileFilter(p, depth+1)
			if err != nil {
				return nil, err
			}
			buf.Write(enc)
		}
		tag := byte(0xa0) // AND
		if inner[0] == '|' {
			tag = 0xa1 // OR
		}
		return berWrap(tag, buf.Bytes()), nil
	case '!':
		sub, err := compileFilter(strings.TrimSpace(inner[1:]), depth+1)
		if err != nil {
			return nil, err
		}
		return berWrap(0xa2, sub), nil
	default:
		k, v, ok := strings.Cut(inner, "=")
		attrName := strings.TrimSpace(k)
		if !ok || !validAttribute.MatchString(attrName) {
			return nil, fmt.Errorf("ldap: unsupported filter expression %q", inner)
		}
		if v == "*" {
			return berWrap(0x87, []byte(attrName)), nil // present
		}
		var buf bytes.Buffer
		buf.Write(berOctetString(attrName))
		value, err := unescapeFilterValue(v)
		if err != nil {
			return nil, err
		}
		buf.Write(berWrap(0x04, value))
		return berWrap(0xa3, buf.Bytes()), nil // equalityMatch
	}
}

func splitSubFilters(s string) ([]string, error) {
	var parts []string
	depth := 0
	start := -1
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			if depth == 0 {
				start = i
			}
			depth++
		case ')':
			depth--
			if depth < 0 {
				return nil, errors.New("ldap: unbalanced parentheses")
			}
			if depth == 0 && start >= 0 {
				parts = append(parts, s[start:i+1])
				start = -1
			}
		default:
			if depth == 0 && s[i] != ' ' {
				return nil, errors.New("ldap: unexpected filter delimiter")
			}
		}
	}
	if depth != 0 || len(parts) == 0 {
		return nil, fmt.Errorf("ldap: malformed compound filter %q", s)
	}
	return parts, nil
}

// Equality assertions in BER carry raw bytes, not RFC 4515 filter text.
func unescapeFilterValue(s string) ([]byte, error) {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if i+2 >= len(s) {
				return nil, errors.New("ldap: truncated filter escape")
			}
			v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if err != nil {
				return nil, errors.New("ldap: invalid filter escape")
			}
			out = append(out, byte(v))
			i += 2
		case '*', '(', ')', 0:
			return nil, errors.New("ldap: unsupported filter assertion")
		default:
			out = append(out, s[i])
		}
	}
	return out, nil
}

// EscapeFilterValue escapes special characters in a search filter assertion value per RFC 4515.
func EscapeFilterValue(v string) string {
	r := strings.NewReplacer(
		`\`, `\5c`,
		`*`, `\2a`,
		`(`, `\28`,
		`)`, `\29`,
		"\x00", `\00`,
	)
	return r.Replace(v)
}

// --- BER Primitives ---

func berWrap(tag byte, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte(tag)
	writeBERLength(&buf, len(payload))
	buf.Write(payload)
	return buf.Bytes()
}

func berInteger(v int) []byte { return berWrap(0x02, encodeInt(v)) }
func berEnum(v int) []byte    { return berWrap(0x0a, encodeInt(v)) }
func berBool(b bool) []byte {
	if b {
		return []byte{0x01, 0x01, 0xff}
	}
	return []byte{0x01, 0x01, 0x00}
}
func berOctetString(s string) []byte { return berWrap(0x04, []byte(s)) }

func encodeInt(v int) []byte {
	if v == 0 {
		return []byte{0}
	}
	var out []byte
	for v > 0 {
		out = append([]byte{byte(v & 0xff)}, out...)
		v >>= 8
	}
	if out[0]&0x80 != 0 {
		out = append([]byte{0}, out...)
	}
	return out
}

func decodeInt(b []byte) int {
	v := 0
	for _, c := range b {
		v = (v << 8) | int(c)
	}
	return v
}

func writeBERLength(buf *bytes.Buffer, n int) {
	if n < 0x80 {
		buf.WriteByte(byte(n))
		return
	}
	var lenBytes []byte
	for t := n; t > 0; t >>= 8 {
		lenBytes = append([]byte{byte(t & 0xff)}, lenBytes...)
	}
	buf.WriteByte(byte(0x80 | len(lenBytes)))
	buf.Write(lenBytes)
}

func readBERPacket(r io.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	tag := hdr[0]
	length := int(hdr[1])
	if length&0x80 != 0 {
		numOctets := length & 0x7f
		if numOctets == 0 || numOctets > 4 {
			return 0, nil, errors.New("ldap: unsupported BER length encoding")
		}
		lb := make([]byte, numOctets)
		if _, err := io.ReadFull(r, lb); err != nil {
			return 0, nil, err
		}
		length = decodeInt(lb)
	}
	if length < 0 || length > maxBERPacketBytes {
		return 0, nil, errors.New("ldap: packet too large")
	}
	if length == 0 {
		return tag, []byte{}, nil
	}
	payload, err := iox.ReadAllMax(io.LimitReader(r, int64(length)), int64(length))
	if err != nil {
		return 0, nil, err
	}
	if len(payload) != length {
		return 0, nil, io.ErrUnexpectedEOF
	}
	return tag, payload, nil
}
