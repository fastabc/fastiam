package iam_test

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"testing"

	"github.com/fastabc/fastiam/authkit/ldap"

	domainid "github.com/fastabc/fastiam/domain/identity"
	identity "github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastkit/cryptox"
)

func TestLDAPMockFallbackLoginAndTestConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveMockLDAP(conn)
		}
	}()

	f := newAuthFixture(t, func(cfg *identity.AuthConfig) { cfg.AllowLoopbackLDAP = true })
	ctx := f.ctx
	f.ensureSystemRealm()
	if _, err := f.svc.IdPs().UpsertLDAPProvider(ctx, domainid.SystemRealmID, identity.LDAPIdPInput{
		ID: "corp-ad", Enabled: true, AutoRegister: true,
		Config: ldap.Config{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, BaseDN: "dc=corp,dc=local", BindDN: "cn=svc,dc=corp,dc=local", BindPassword: "svc-secret"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.IdPs().TestLDAPConnection(ctx, domainid.SystemRealmID, "corp-ad"); err != nil {
		t.Fatalf("TestLDAPConnection: %v", err)
	}
	res, err := f.svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: "alice@corp.local", Password: "AliceLDAPPass!", IP: "10.0.0.9", HTTPS: true})
	if err != nil || res.Account.Email != "alice@corp.local" || res.Account.LastLoginMethod != "ldap" {
		t.Fatalf("LDAP login: %+v err=%v", res.Account, err)
	}
	if _, err := f.svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: "alice@corp.local", Password: "WrongPass!", IP: "10.0.0.9"}); !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("bad LDAP pass: %v", err)
	}
}

// --- Minimal Mock LDAPv3 BER responder ---

func serveMockLDAP(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	for {
		tag, payload, err := readBER(r)
		if err != nil || tag != 0x30 {
			return
		}
		br := bytes.NewReader(payload)
		_, idBytes, err := readBER(br)
		if err != nil {
			return
		}
		msgID := decodeBERInt(idBytes)
		opTag, opBody, err := readBER(br)
		if err != nil {
			return
		}
		switch opTag {
		case 0x60:
			or := bytes.NewReader(opBody)
			_, _, _ = readBER(or)
			_, dnBytes, _ := readBER(or)
			_, pwBytes, _ := readBER(or)
			code, diag := 49, "invalid credentials"
			if (string(dnBytes) == "cn=svc,dc=corp,dc=local" && string(pwBytes) == "svc-secret") ||
				(string(dnBytes) == "uid=alice,ou=users,dc=corp,dc=local" && string(pwBytes) == "AliceLDAPPass!") {
				code, diag = 0, ""
			}
			sendLDAPRes(conn, msgID, 0x61, code, diag)
		case 0x63:
			if bytes.Contains(opBody, []byte("alice")) {
				var attrs, entry, msg bytes.Buffer
				for _, kv := range [][2]string{{"mail", "alice@corp.local"}, {"cn", "Alice Corp"}, {"entryUUID", "11111111-2222-3333-4444-555555555555"}} {
					attrs.Write(wrapBER(0x30, append(berStr(kv[0]), wrapBER(0x31, berStr(kv[1]))...)))
				}
				entry.Write(berStr("uid=alice,ou=users,dc=corp,dc=local"))
				entry.Write(wrapBER(0x30, attrs.Bytes()))
				msg.Write(berInt(msgID))
				msg.Write(wrapBER(0x64, entry.Bytes()))
				_, _ = conn.Write(wrapBER(0x30, msg.Bytes()))
			}
			sendLDAPRes(conn, msgID, 0x65, 0, "")
		}
	}
}

func sendLDAPRes(conn net.Conn, msgID int, opTag byte, code int, diag string) {
	var body, msg bytes.Buffer
	body.Write(wrapBER(0x0a, encodeBERInt(code)))
	body.Write(berStr(""))
	body.Write(berStr(diag))
	msg.Write(berInt(msgID))
	msg.Write(wrapBER(opTag, body.Bytes()))
	_, _ = conn.Write(wrapBER(0x30, msg.Bytes()))
}

func wrapBER(tag byte, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte(tag)
	if n := len(payload); n < 0x80 {
		buf.WriteByte(byte(n))
	} else {
		var lb []byte
		for t := n; t > 0; t >>= 8 {
			lb = append([]byte{byte(t & 0xff)}, lb...)
		}
		buf.WriteByte(byte(0x80 | len(lb)))
		buf.Write(lb)
	}
	buf.Write(payload)
	return buf.Bytes()
}

func berInt(v int) []byte    { return wrapBER(0x02, encodeBERInt(v)) }
func berStr(s string) []byte { return wrapBER(0x04, []byte(s)) }

func encodeBERInt(v int) []byte {
	if v == 0 {
		return []byte{0}
	}
	var out []byte
	for ; v > 0; v >>= 8 {
		out = append([]byte{byte(v & 0xff)}, out...)
	}
	if out[0]&0x80 != 0 {
		out = append([]byte{0}, out...)
	}
	return out
}

func decodeBERInt(b []byte) (v int) {
	for _, c := range b {
		v = (v << 8) | int(c)
	}
	return v
}

func readBER(r interface{ Read([]byte) (int, error) }) (byte, []byte, error) {
	readExact := func(n int) ([]byte, error) {
		buf := make([]byte, n)
		for off := 0; off < n; {
			k, err := r.Read(buf[off:])
			if err != nil {
				return nil, err
			}
			off += k
		}
		return buf, nil
	}
	hdr, err := readExact(2)
	if err != nil {
		return 0, nil, err
	}
	length := int(hdr[1])
	if length&0x80 != 0 {
		lb, err := readExact(length & 0x7f)
		if err != nil {
			return 0, nil, err
		}
		length = decodeBERInt(lb)
	}
	buf, err := readExact(length)
	return hdr[0], buf, err
}

func TestTestLDAPConfigForcesAllowLoopbackFalse(t *testing.T) {
	f := newAuthFixture(t)
	box, err := cryptox.NewSecretBox("k1", map[string][]byte{"k1": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	idps, err := identity.NewIdPService(f.st, identity.NewRealmRegistry(f.st), box, false)
	if err != nil {
		t.Fatal(err)
	}
	// Caller attempts to smuggle AllowLoopback=true while service allowLoopbackLDAP=false.
	err = idps.TestLDAPConfig(t.Context(), ldap.Config{
		Enabled: true, Host: "127.0.0.1", Port: 389, BaseDN: "dc=example,dc=test",
		UserFilter: "(uid=%s)", AllowLoopback: true,
	})
	if err == nil {
		t.Fatal("TestLDAPConfig must reject loopback when allowLoopbackLDAP is false")
	}
}
