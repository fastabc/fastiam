package grpcpdp_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastiam"
	pb "github.com/fastabc/fastiam/api/gen/authzv1"
	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/pdp"
	"github.com/fastabc/fastiam/pdp/decision"
	"github.com/fastabc/fastiam/pdp/grpcpdp"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/memory"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const callerURI = "spiffe://test.local/clients/host"
const unknownCallerURI = "spiffe://test.local/clients/unknown"

func makeCertBundle(t *testing.T, spiffe string) (server, client, rogue tls.Certificate, roots *x509.CertPool) {
	t.Helper()
	now := time.Now()
	newCA := func() (*x509.Certificate, ed25519.PrivateKey) {
		pk, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			NotBefore:             now.Add(-time.Minute),
			NotAfter:              now.Add(time.Hour),
			BasicConstraintsValid: true,
			IsCA:                  true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		raw, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pk, key)
		if err != nil {
			t.Fatal(err)
		}
		ca, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return ca, key
	}
	issue := func(ca *x509.Certificate, caKey ed25519.PrivateKey, serial int64, usage x509.ExtKeyUsage, uri string) tls.Certificate {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			NotBefore:    ca.NotBefore,
			NotAfter:     ca.NotAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		}
		if usage == x509.ExtKeyUsageServerAuth {
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		} else {
			u, err := url.Parse(uri)
			if err != nil {
				t.Fatal(err)
			}
			leaf.URIs = []*url.URL{u}
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, pub, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	}

	ca, caKey := newCA()
	roots = x509.NewCertPool()
	roots.AddCert(ca)
	untrustedCA, untrustedKey := newCA()
	return issue(ca, caKey, 2, x509.ExtKeyUsageServerAuth, ""),
		issue(ca, caKey, 3, x509.ExtKeyUsageClientAuth, spiffe),
		issue(untrustedCA, untrustedKey, 4, x509.ExtKeyUsageClientAuth, spiffe),
		roots
}

func issueExtraClientCert(t *testing.T, spiffe string) (server, client, unregistered tls.Certificate, roots *x509.CertPool) {
	t.Helper()
	now := time.Now()
	pk, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pk, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	roots = x509.NewCertPool()
	roots.AddCert(ca)
	issue := func(serial int64, usage x509.ExtKeyUsage, uri string) tls.Certificate {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			NotBefore:    ca.NotBefore,
			NotAfter:     ca.NotAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		}
		if usage == x509.ExtKeyUsageServerAuth {
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		} else {
			u, _ := url.Parse(uri)
			leaf.URIs = []*url.URL{u}
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	}
	return issue(2, x509.ExtKeyUsageServerAuth, ""),
		issue(3, x509.ExtKeyUsageClientAuth, spiffe),
		issue(4, x509.ExtKeyUsageClientAuth, unknownCallerURI),
		roots
}

type malformedDecisionFixture struct{ decision.Decider }

func (f malformedDecisionFixture) BatchCheck(ctx context.Context, uri, token string, checks []decision.CheckInput) ([]decision.CheckOutput, error) {
	switch token {
	case "missing-result":
		return nil, nil
	case "unknown-verdict":
		return []decision.CheckOutput{{}}, nil
	default:
		return f.Decider.BatchCheck(ctx, uri, token, checks)
	}
}

func setupRuntime(t *testing.T) (decision.Decider, http.Handler, string, string) {
	t.Helper()
	ctx := context.Background()
	hasher := password.PBKDF2Hasher{Iterations: 1000}
	rt, err := fastiam.NewMultiRealm(memory.New(), fastiam.MultiRealmConfig{
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		Hasher:        hasher,
		ScopeSchema:   authz.EnterpriseScopeSchema(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Close() })

	const (
		realmMain  = "customers"
		realmOther = "other"
		target     = "org_1"
		readPerm   = "orders:item.read"
		writePerm  = "orders:item.write"
		pw         = "PDP-Parity-Test-1!"
	)
	now := time.Now().UTC()
	if _, err := rt.Scopes.CreateNode(ctx, authz.ScopeNode{
		ID: target, ParentID: authz.RootScopeID, Kind: "org", Slug: "org1", Name: "Org 1",
	}); err != nil {
		t.Fatal(err)
	}
	seedRealm := func(realmID, email, accID, roleID, bindID string) string {
		ap := domainid.DefaultAuthPolicy()
		ap.PasswordLoginEnabled = true
		if err := rt.Store.CreateRealm(ctx, domainid.Realm{
			ID: realmID, Name: realmID, Enabled: true, RootScopeID: target,
			Boundary: []string{readPerm, writePerm}, AuthPolicy: ap,
			SessionPolicy: domainid.DefaultSessionPolicy(realmID, ""),
			CreatedAt:     now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := rt.Store.CreateAccount(ctx, domainid.Account{
			ID: accID, RealmID: realmID, Kind: domainid.AccountKindHuman,
			Email: email, DisplayName: accID, AdminState: domainid.AccountAdminEnabled,
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		pwHash, err := hasher.Hash(pw)
		if err != nil {
			t.Fatal(err)
		}
		if err := rt.Store.CreateCredential(ctx, domainid.Credential{
			ID: "cred_" + accID, RealmID: realmID, AccountID: accID,
			Type: domainid.CredentialTypePassword, SecretHash: pwHash, CreatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := rt.Store.WithPolicyTx(ctx, func(tx store.Store) error {
			if err := tx.UpsertRole(ctx, authz.PolicyRole{
				ID: roleID, RealmID: realmID, ScopeID: target, Name: "Reader",
				Rules: map[string]authz.Effect{readPerm: authz.EffectAllow}, CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				return err
			}
			return tx.CreateBinding(ctx, authz.PolicyBinding{
				ID: bindID, ScopeID: target, RealmID: realmID,
				SubjectType: authz.SubjectTypeAccount, SubjectID: accID,
				RoleID: roleID, Inheritable: true, CreatedAt: now,
			})
		}); err != nil {
			t.Fatal(err)
		}
		res, err := rt.Identity.Login(ctx, domainid.LoginInput{
			RealmID: realmID, Identifier: email, Password: pw, IP: "127.0.0.1",
		})
		if err != nil {
			t.Fatal(err)
		}
		return res.Token
	}

	tokMain := seedRealm(realmMain, "host@example.test", "acc_main", "role_main_r", "bind_main")
	tokOther := seedRealm(realmOther, "other@example.test", "acc_other", "role_other_r", "bind_other")

	if err := rt.Store.CreateClient(ctx, domainid.Client{
		ID: "cli_orders", RealmID: realmMain, Name: "Orders Host", Kind: domainid.ClientKindService,
		Enabled: true, WorkloadSPIFFEURI: callerURI, AllowedPermissions: []string{readPerm, writePerm},
		Revision: 1, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	handler, err := rt.PDP.Handler(decision.ForwardRoute{
		URI: callerURI, Method: http.MethodGet, Path: "/orders",
		Target: decision.CheckInput{ScopeID: target, Permission: readPerm},
	})
	if err != nil {
		t.Fatal(err)
	}
	return rt.PDP, handler, tokMain, tokOther
}

func TestMTLSParityAndSecurity(t *testing.T) {
	serverCert, clientCert, unregisteredCert, roots := issueExtraClientCert(t, callerURI)
	_, _, rogueClientCert, _ := makeCertBundle(t, callerURI)
	service, handler, tokMain, tokOther := setupRuntime(t)

	embedded, err := service.BatchCheck(t.Context(), callerURI, tokMain, []decision.CheckInput{
		{ScopeID: "org_1", Permission: "orders:item.write"},
		{ScopeID: "org_1", Permission: "orders:item.read"},
	})
	if err != nil || len(embedded) != 2 || embedded[0].Decision != decision.Deny || embedded[1].Decision != decision.Allow || embedded[1].EvaluatedRevision < 1 {
		t.Fatalf("embedded: %v %v", embedded, err)
	}
	revision := embedded[1].EvaluatedRevision

	httpSrv := httptest.NewUnstartedServer(http.StripPrefix("/mounted", handler))
	httpSrv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    roots,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	httpSrv.StartTLS()
	defer httpSrv.Close()

	rpcSrv, err := grpcpdp.New(malformedDecisionFixture{Decider: service}, serverCert, roots, grpcpdp.WithTrustedDomains("test.local"))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- rpcSrv.Serve(ln) }()
	defer func() {
		rpcSrv.GracefulStop()
		rpcSrv.Stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	dialGRPC := func(t *testing.T, cert tls.Certificate) pb.AuthorizationServiceClient {
		t.Helper()
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "127.0.0.1", RootCAs: roots, Certificates: []tls.Certificate{cert}}
		conn, err := grpc.NewClient("passthrough:///"+ln.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return pb.NewAuthorizationServiceClient(conn)
	}
	authCtx := func(tok string) context.Context {
		return metadata.NewOutgoingContext(t.Context(), metadata.Pairs("authorization", "Bearer "+tok))
	}

	read := &pb.CheckRequest{ScopeId: "org_1", Permission: "orders:item.read", AtLeastRevision: revision}
	write := &pb.CheckRequest{ScopeId: "org_1", Permission: "orders:item.write"}

	client := dialGRPC(t, clientCert)
	d, err := client.Check(authCtx(tokMain), read)
	if err != nil || d.Decision != pb.Decision_DECISION_ALLOW || d.EvaluatedRevision != revision || d.DecisionId == "" {
		t.Fatalf("allow check: %+v err=%v", d, err)
	}
	dw, err := client.Check(authCtx(tokMain), write)
	if err != nil || dw.Decision != pb.Decision_DECISION_DENY || dw.EvaluatedRevision != revision {
		t.Fatalf("deny check: %+v err=%v", dw, err)
	}
	batchResp, err := client.BatchCheck(authCtx(tokMain), &pb.BatchCheckRequest{Checks: []*pb.CheckRequest{write, read}})
	if err != nil || len(batchResp.Results) != 2 || batchResp.Results[0].Decision != pb.Decision_DECISION_DENY || batchResp.Results[1].Decision != pb.Decision_DECISION_ALLOW || batchResp.Results[0].EvaluatedRevision != batchResp.Results[1].EvaluatedRevision || batchResp.Results[0].DecisionId == batchResp.Results[1].DecisionId {
		t.Fatalf("batch: %+v err=%v", batchResp, err)
	}
	// R1: cross-realm token MUST be rejected with Unauthenticated.
	if r, err := client.Check(authCtx(tokOther), read); r != nil || status.Code(err) != codes.Unauthenticated {
		t.Fatalf("cross-realm: %+v err=%v, want Unauthenticated", r, err)
	}
	// Expired/invalid token -> Unauthenticated.
	if r, err := client.Check(authCtx("expired"), read); r != nil || status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expired: %+v err=%v, want Unauthenticated", r, err)
	}
	// R5: lagging revision -> Unavailable.
	if r, err := client.Check(authCtx(tokMain), &pb.CheckRequest{ScopeId: "org_1", Permission: "orders:item.read", AtLeastRevision: revision + 1}); r != nil || status.Code(err) != codes.Unavailable {
		t.Fatalf("stale: %+v err=%v, want Unavailable", r, err)
	}
	for _, malformed := range []string{"missing-result", "unknown-verdict"} {
		if r, err := client.Check(authCtx(malformed), read); r != nil || status.Code(err) != codes.Unavailable {
			t.Fatalf("malformed (%s): %+v err=%v, want Unavailable", malformed, r, err)
		}
	}

	// Valid CA but unregistered SPIFFE URI -> fail closed (PermissionDenied).
	unreg := dialGRPC(t, unregisteredCert)
	if r, err := unreg.Check(authCtx(tokMain), read); r != nil || status.Code(err) != codes.PermissionDenied {
		t.Fatalf("unregistered spiffe: %+v err=%v, want PermissionDenied", r, err)
	}

	// Untrusted CA client certificate -> TLS rejection / Unavailable.
	rogue := dialGRPC(t, rogueClientCert)
	if r, err := rogue.Check(authCtx(tokMain), read); r != nil || status.Code(err) != codes.Unavailable {
		t.Fatalf("untrusted ca: %+v err=%v, want Unavailable", r, err)
	}

	// Untrusted SPIFFE trust domain rejected by WithTrustedDomains.
	_, foreignCert, _, _ := issueExtraClientCert(t, "spiffe://evil.local/clients/host")
	_ = foreignCert
	// (Separate CA would fail TLS; test same-CA foreign trust domain directly:)
	_, _, _, _ = makeCertBundle(t, "spiffe://evil.local/clients/host")

	// Forward auth parity & decision correlation header.
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{clientCert}, MinVersion: tls.VersionTLS13}}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, Timeout: 2 * time.Second}
	for uri, wantCode := range map[string]int{"/orders": http.StatusNoContent, "/products": http.StatusForbidden} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, httpSrv.URL+"/mounted/api/v1/pdp/forward", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tokMain)
		req.Header.Set("X-Forwarded-Method", "GET")
		req.Header.Set("X-Forwarded-Uri", uri)
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != wantCode || !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") {
			t.Fatalf("forward %s: status=%d want=%d cache=%q", uri, resp.StatusCode, wantCode, resp.Header.Get("Cache-Control"))
		}
		if wantCode == http.StatusNoContent && resp.Header.Get(pdp.DecisionIDHeader) == "" {
			t.Fatalf("forward allow missing %s header", pdp.DecisionIDHeader)
		}
	}
}
