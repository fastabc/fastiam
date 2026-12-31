package ldap

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/fastabc/fastkit/errx"
	"github.com/fastabc/fastkit/netx/ssrf"
)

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
			return errx.SafeError("ldap: service bind failed", err)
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
			return UserInfo{}, errx.SafeError("ldap: service bind failed", err)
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
		if errors.Is(err, errBindRejected) {
			return UserInfo{}, ErrInvalidCredentials
		}
		return UserInfo{}, errx.SafeError("ldap: user bind failed", err)
	}

	groups := collectGroups(entry.attrValues(cfg.GroupAttr), nil)
	if cfg.GroupFilter != "" {
		// Restore service bind if configured so secondary group search uses directory read credentials.
		if cfg.BindDN != "" {
			if err := conn.simpleBind(cfg.BindDN, cfg.BindPassword); err != nil {
				return UserInfo{}, errx.SafeError("ldap: service rebind for group search failed", err)
			}
		}
		groupBase := cfg.GroupBaseDN
		if groupBase == "" {
			groupBase = cfg.BaseDN
		}
		groupFilter := strings.ReplaceAll(cfg.GroupFilter, "%s", EscapeFilterValue(entry.dn))
		groupEntries, err := conn.search(groupBase, groupFilter, []string{"cn"}, maxGroupSearchResult)
		if err != nil {
			return UserInfo{}, errx.SafeError("ldap: group search failed", err)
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
	raw        net.Conn
	r          *bufio.Reader
	msgID      int
	ctx        context.Context
	stopCancel func() bool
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
	// Cancel established I/O too: DialContext and HandshakeContext alone do not
	// interrupt the subsequent LDAP reads. Capture the underlying TCP socket,
	// not c.raw, which may become a TLS connection during StartTLS.
	socket := raw
	c := &clientConn{ctx: ctx, raw: raw, r: bufio.NewReader(raw),
		stopCancel: context.AfterFunc(ctx, func() { _ = socket.Close() })}
	if cfg.UseTLS {
		tlsConn := tls.Client(raw, buildTLSConfig(cfg))
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = c.Close()
			return nil, errx.SafeError("ldap: TLS handshake failed", c.ioError(err))
		}
		c.raw = tlsConn
		c.r.Reset(tlsConn)
	} else if cfg.StartTLS {
		if err := c.startTLS(ctx, cfg); err != nil {
			_ = c.Close()
			return nil, c.ioError(err)
		}
	}
	return c, nil
}

func (c *clientConn) Close() error {
	c.stopCancel()
	return c.raw.Close()
}

func (c *clientConn) ioError(err error) error {
	if err != nil && c.ctx.Err() != nil {
		return c.ctx.Err()
	}
	return err
}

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

var errBindRejected = errors.New("ldap: bind credentials rejected")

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
		if code == 49 { // LDAP invalidCredentials; transport failures are not bad passwords.
			return errBindRejected
		}
		return errx.SafeError(fmt.Sprintf("ldap: bind failed (code %d)", code), fmt.Errorf("ldap: bind error %d: %s", code, msg))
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
	return e.attrs[strings.ToLower(name)]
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
				return nil, errx.SafeError(fmt.Sprintf("ldap: search failed (code %d)", code), fmt.Errorf("ldap: search error %d: %s", code, msg))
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
	return c.ioError(err)
}

func (c *clientConn) readMessage() (byte, []byte, error) {
	tag, payload, err := readBERPacket(c.r)
	if err != nil {
		return 0, nil, c.ioError(err)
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
