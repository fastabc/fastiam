package ldap

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func handleMockLDAPConn(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	boundDN := ""
	for {
		tag, payload, err := readBERPacket(r)
		if err != nil || tag != 0x30 {
			return
		}
		br := bytes.NewReader(payload)
		_, idBytes, err := readBERPacket(br)
		if err != nil {
			return
		}
		msgID := decodeInt(idBytes)
		opTag, opBody, err := readBERPacket(br)
		if err != nil {
			return
		}
		switch opTag {
		case 0x60:
			or := bytes.NewReader(opBody)
			_, _, _ = readBERPacket(or)
			_, dnBytes, _ := readBERPacket(or)
			_, pwBytes, _ := readBERPacket(or)
			dn, pw := string(dnBytes), string(pwBytes)
			code, msg := 49, "invalid credentials"
			if (dn == "cn=svc,dc=corp,dc=local" && pw == "svc-secret") ||
				(dn == "uid=alice,ou=users,dc=corp,dc=local" && pw == "AlicePass123!") ||
				(dn == "uid=bob,ou=users,dc=corp,dc=local" && pw == "BobPass123!") {
				code, msg, boundDN = 0, "", dn
			}
			writeLDAPResult(conn, msgID, 0x61, code, msg)
		case 0x63:
			switch {
			case bytes.Contains(opBody, []byte("groupOfNames")):
				if boundDN == "uid=alice,ou=users,dc=corp,dc=local" {
					writeLDAPResult(conn, msgID, 0x65, 50, "insufficientAccessRights")
					continue
				}
				if bytes.Contains(opBody, []byte("uid=alice,ou=users,dc=corp,dc=local")) {
					writeSearchEntry(conn, msgID, "cn=Platform-Admins,ou=groups,dc=corp,dc=local", map[string][]string{"cn": {"Platform-Admins"}})
					writeSearchEntry(conn, msgID, "cn=Engineering,ou=groups,dc=corp,dc=local", map[string][]string{"cn": {"Engineering"}})
				}
				writeLDAPResult(conn, msgID, 0x65, 0, "")
			case bytes.Contains(opBody, []byte("alice")):
				writeSearchEntry(conn, msgID, "uid=alice,ou=users,dc=corp,dc=local", map[string][]string{
					"mail": {"Alice@Corp.Local"}, "cn": {"Alice LDAP"}, "entryUUID": {"712ef819-fa73-43da-97f3-b96994460c11"},
					"memberOf": {"cn=Engineering,ou=groups,dc=corp,dc=local", "cn=Security,ou=groups,dc=corp,dc=local"},
				})
				if bytes.Contains(opBody, []byte("two-alice")) {
					writeSearchEntry(conn, msgID, "uid=alice2,ou=users,dc=corp,dc=local", map[string][]string{"mail": {"alice2@corp.local"}})
				}
				writeLDAPResult(conn, msgID, 0x65, 0, "")
			case bytes.Contains(opBody, []byte("bob")):
				writeSearchEntry(conn, msgID, "uid=bob,ou=users,dc=corp,dc=local", map[string][]string{"mail": {"bob@corp.local"}, "objectGUID": {"\x01\x02\x03\x04\x05\x06\x07\x08"}})
				writeLDAPResult(conn, msgID, 0x65, 0, "")
			default:
				writeLDAPResult(conn, msgID, 0x65, 0, "")
			}
		}
	}
}

func writeSearchEntry(conn net.Conn, msgID int, dn string, attrsMap map[string][]string) {
	var attrs, entry, msg bytes.Buffer
	for name, vals := range attrsMap {
		var valBuf bytes.Buffer
		for _, v := range vals {
			valBuf.Write(berOctetString(v))
		}
		attrs.Write(berWrap(0x30, append(berOctetString(name), berWrap(0x31, valBuf.Bytes())...)))
	}
	entry.Write(berOctetString(dn))
	entry.Write(berWrap(0x30, attrs.Bytes()))
	msg.Write(berInteger(msgID))
	msg.Write(berWrap(0x64, entry.Bytes()))
	_, _ = conn.Write(berWrap(0x30, msg.Bytes()))
}

func writeLDAPResult(conn net.Conn, msgID int, opTag byte, code int, diag string) {
	var body, msg bytes.Buffer
	body.Write(berEnum(code))
	body.Write(berOctetString(""))
	body.Write(berOctetString(diag))
	msg.Write(berInteger(msgID))
	msg.Write(berWrap(opTag, body.Bytes()))
	_, _ = conn.Write(berWrap(0x30, msg.Bytes()))
}

// A canceled login must neither wait for the directory's I/O timeout nor
// count as a rejected password when the directory stalls during the user bind.
func TestCancelPendingUserBind(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	bindSeen := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, _, err := readBERPacket(conn); err != nil {
			return
		}
		writeSearchEntry(conn, 1, "uid=test,dc=example", nil)
		writeLDAPResult(conn, 1, 0x65, 0, "")
		if _, _, err := readBERPacket(conn); err != nil {
			return
		}
		close(bindSeen)
		<-release
	}()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := Authenticate(ctx, Config{
			Enabled: true, Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port,
			BaseDN: "dc=example", AllowLoopback: true,
		}, "test", "unit-test-password")
		result <- err
	}()
	select {
	case <-bindSeen:
	case err := <-result:
		t.Fatalf("login ended before user bind: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("directory did not receive the user bind")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) || errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("expected cancellation, not rejected credentials: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancel did not interrupt the active LDAP operation")
	}
}

func TestLDAPAuthenticateGroupsFilterValidationAndTLS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockLDAPConn(c)
		}
	}()

	cfg := DefaultConfig()
	cfg.Enabled, cfg.Host, cfg.Port, cfg.AllowLoopback = true, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port, true
	cfg.BaseDN, cfg.BindDN, cfg.BindPassword = "dc=corp,dc=local", "cn=svc,dc=corp,dc=local", "svc-secret"
	cfg.GroupBaseDN, cfg.GroupFilter = "ou=groups,dc=corp,dc=local", "(&(objectClass=groupOfNames)(member=%s))"
	cl, err := NewClient(cfg)
	if err != nil || cl.Config().BindPassword != "" {
		t.Fatalf("NewClient / password scrub: %v", err)
	}

	ctx := context.Background()
	if err := cl.TestConnection(ctx); err != nil {
		t.Fatalf("TestConnection: %v", err)
	}
	info, err := cl.Authenticate(ctx, "alice@corp.local", "AlicePass123!")
	wantGroups := []string{"cn=Engineering,ou=groups,dc=corp,dc=local", "cn=Security,ou=groups,dc=corp,dc=local", "cn=Platform-Admins,ou=groups,dc=corp,dc=local"}
	if err != nil || info.Email != "alice@corp.local" || info.Name != "Alice LDAP" || info.Subject != "uuid:712ef819-fa73-43da-97f3-b96994460c11" || !slices.Equal(info.Groups, wantGroups) {
		t.Fatalf("alice auth: %+v err=%v", info, err)
	}
	if bob, err := cl.Authenticate(ctx, "bob", "BobPass123!"); err != nil || bob.Subject != "guid:0102030405060708" || bob.Name != "bob" || len(bob.Groups) != 0 {
		t.Fatalf("bob auth: %+v err=%v", bob, err)
	}
	for _, tc := range []struct {
		id, pw string
		want   error
	}{
		{"two-alice", "AlicePass123!", ErrAmbiguousUser},
		{"alice@corp.local", "WrongPass", ErrInvalidCredentials},
		{"nobody@corp.local", "AlicePass123!", ErrUserNotFound},
		{"", "AlicePass123!", ErrInvalidCredentials},
	} {
		if _, err := cl.Authenticate(ctx, tc.id, tc.pw); !errors.Is(err, tc.want) {
			t.Errorf("auth(%q): got %v want %v", tc.id, err, tc.want)
		}
	}
	disCfg := cfg
	disCfg.Enabled = false
	if _, err := Authenticate(ctx, disCfg, "alice", "AlicePass123!"); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled: %v", err)
	}
	badSvc := cfg
	badSvc.BindPassword = "wrong"
	if err := TestConnection(ctx, badSvc); err == nil {
		t.Fatal("expected TestConnection failure")
	}

	// Filter escaping, compilation & config validation.
	for _, raw := range []string{"alice", "Al(ice)*", "a\\b\x00c", "é"} {
		got, err := EncodeFilter("(uid=" + EscapeFilterValue(raw) + ")")
		if err != nil || !bytes.Equal(berWrap(0xa3, append(berOctetString("uid"), berOctetString(raw)...)), got) {
			t.Errorf("escape %q: %v", raw, err)
		}
	}
	for _, good := range []string{"(&(objectClass=person)(!(disabled=true))(|(mail=a@b)(uid=*)))", "(cn=Alice)"} {
		if _, err := EncodeFilter(good); err != nil {
			t.Errorf("good filter %q: %v", good, err)
		}
	}
	for _, bad := range []string{"", "uid=alice", "()", "(uid=\\)", "(uid=\\zz)", "(uid=a*b)", "(bad_attr=a)", "(&(uid=a)", strings.Repeat("(!", maxFilterDepth+2) + "(uid=a)" + strings.Repeat(")", maxFilterDepth+2)} {
		if _, err := EncodeFilter(bad); err == nil {
			t.Errorf("bad filter accepted: %q", bad)
		}
	}
	for _, bad := range []Config{
		{Host: "directory.example.test", Enabled: true},
		{Host: "directory.example.test", UseTLS: true, InsecureSkipVerify: true},
		{Host: "directory.example.test", UseTLS: true, TLSConfig: &tls.Config{InsecureSkipVerify: true}},
		{Host: "directory.example.test", UseTLS: true, StartTLS: true},
		{Host: "directory.example.test", StartTLS: true, BindDN: "cn=svc"},
	} {
		if err := bad.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("bad config %+v: %v", bad, err)
		}
	}
	if err := (Config{Host: "directory.example.test", StartTLS: true}).Validate(); err != nil {
		t.Fatalf("valid StartTLS: %v", err)
	}
	if iss := (Config{Host: "dir.example.com", UseTLS: true, BaseDN: strings.Repeat("ou=very-long-unit,", 30)}).Issuer(); len(iss) > 255 || !strings.HasPrefix(iss, "ldap:sha256:") {
		t.Fatalf("bounded issuer: len=%d %q", len(iss), iss)
	}

	// LDAPS & StartTLS with verified RootCAs.
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	cert := fixture.TLS.Certificates[0]
	parsedCert, _ := x509.ParseCertificate(cert.Certificate[0])
	fixture.Close()
	pool := x509.NewCertPool()
	pool.AddCert(parsedCert)

	for _, mode := range []string{"LDAPS", "StartTLS"} {
		srv, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = srv.Close() })
		tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		go func(m string) {
			c, err := srv.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			if m == "StartTLS" {
				tag, payload, err := readBERPacket(c)
				if err != nil || tag != 0x30 || !bytes.Contains(payload, []byte("1.3.6.1.4.1.1466.20037")) {
					return
				}
				writeLDAPResult(c, 1, 0x78, 0, "")
			}
			handleMockLDAPConn(tls.Server(c, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}))
		}(mode)
		u, err := Authenticate(tctx, Config{Enabled: true, Host: "127.0.0.1", Port: srv.Addr().(*net.TCPAddr).Port, UseTLS: mode == "LDAPS", StartTLS: mode == "StartTLS", TLSConfig: &tls.Config{RootCAs: pool}, AllowLoopback: true}, "alice", "AlicePass123!")
		cancel()
		if err != nil || u.Email != "alice@corp.local" || len(u.Groups) != 2 {
			t.Fatalf("%s auth: %+v err=%v", mode, u, err)
		}
	}
}
