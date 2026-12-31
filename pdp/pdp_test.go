package pdp_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/pdp"
	"github.com/fastabc/fastiam/pdp/decision"
	"github.com/fastabc/fastiam/policy"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/memory"
)

type staticStoreAuthn struct {
	tokens map[string]domainid.Principal
}

func (a staticStoreAuthn) AuthenticateAnyToken(_ context.Context, raw string) (domainid.Principal, error) {
	p, ok := a.tokens[raw]
	if !ok {
		return domainid.Principal{}, decision.ErrUnauthorized
	}
	return p, nil
}

func (a staticStoreAuthn) AuthenticateAnyTokenOnStore(ctx context.Context, _ store.Store, raw string) (domainid.Principal, error) {
	return a.AuthenticateAnyToken(ctx, raw)
}

func makeSPIFFEState(t *testing.T, spiffe string, notAfter time.Time) *tls.ConnectionState {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(spiffe)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "workload"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     notAfter,
		URIs:         []*url.URL{u},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.ConnectionState{
		Version:           tls.VersionTLS13,
		HandshakeComplete: true,
		PeerCertificates:  []*x509.Certificate{cert},
		VerifiedChains:    [][]*x509.Certificate{{cert}},
	}
}

func TestPDPRealmIsolationRevisionLagAndForwardRoute(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	now := time.Now().UTC()
	const uri = "spiffe://example.test/ns/gw/sa/edge"

	_ = st.CreateRealm(ctx, domainid.Realm{ID: "r1", Name: "R1", Enabled: true, RootScopeID: authz.RootScopeID, Boundary: []string{"app:*"}, CreatedAt: now, UpdatedAt: now})
	_ = st.CreateRealm(ctx, domainid.Realm{ID: "r2", Name: "R2", Enabled: true, RootScopeID: authz.RootScopeID, Boundary: []string{"app:*"}, CreatedAt: now, UpdatedAt: now})
	_ = st.CreateAccount(ctx, domainid.Account{ID: "u1", RealmID: "r1", Kind: domainid.AccountKindHuman, Email: "u1@example.test", AdminState: domainid.AccountAdminEnabled, CreatedAt: now, UpdatedAt: now})
	_ = st.CreateAccount(ctx, domainid.Account{ID: "u2", RealmID: "r2", Kind: domainid.AccountKindHuman, Email: "u2@example.test", AdminState: domainid.AccountAdminEnabled, CreatedAt: now, UpdatedAt: now})
	_ = st.CreateClient(ctx, domainid.Client{ID: "gw", RealmID: "r1", Name: "GW", Kind: domainid.ClientKindService, Enabled: true, WorkloadSPIFFEURI: uri, AllowedPermissions: []string{"app:doc.read"}, Revision: 1, CreatedAt: now, UpdatedAt: now})
	_, _ = st.WithPolicyTx(ctx, func(tx store.Store) error {
		_ = tx.UpsertRole(ctx, authz.PolicyRole{ID: "role_r", RealmID: "r1", ScopeID: authz.RootScopeID, Name: "Reader", Rules: map[string]authz.Effect{"app:doc.read": authz.EffectAllow}})
		return tx.CreateBinding(ctx, authz.PolicyBinding{ID: "b1", ScopeID: authz.RootScopeID, RealmID: "r1", SubjectType: authz.SubjectTypeAccount, SubjectID: "u1", RoleID: "role_r", Inheritable: true})
	})

	eng := policy.NewEngine(st, nil)
	svc, err := pdp.NewStoreService(st, eng, staticStoreAuthn{tokens: map[string]domainid.Principal{
		"tok_r1": {RealmID: "r1", AccountID: "u1"},
		"tok_r2": {RealmID: "r2", AccountID: "u2"},
	}})
	if err != nil {
		t.Fatal(err)
	}

	// R1: cross-realm token MUST be rejected with ErrUnauthorized.
	if _, err := svc.Check(ctx, uri, "tok_r2", decision.CheckInput{ScopeID: authz.RootScopeID, Permission: "app:doc.read"}); !errors.Is(err, decision.ErrUnauthorized) {
		t.Fatalf("R1 cross-realm err = %v, want ErrUnauthorized", err)
	}
	// R5: lagging revision MUST fail closed with ErrUnavailable.
	if _, err := svc.Check(ctx, uri, "tok_r1", decision.CheckInput{ScopeID: authz.RootScopeID, Permission: "app:doc.read", AtLeastRevision: 9999}); !errors.Is(err, decision.ErrUnavailable) {
		t.Fatalf("R5 revision lag err = %v, want ErrUnavailable", err)
	}
	// R2: disabling account MUST deny immediately even with unchanged PolicyVersion.
	out, err := svc.Check(ctx, uri, "tok_r1", decision.CheckInput{ScopeID: authz.RootScopeID, Permission: "app:doc.read"})
	if err != nil || out.Decision != decision.Allow {
		t.Fatalf("expected allow before disable: %+v err=%v", out, err)
	}
	acc, _ := st.GetAccount(ctx, "r1", "u1")
	acc.AdminState = domainid.AccountAdminDisabled
	_ = st.UpdateAccount(ctx, acc)
	outAfter, err := svc.Check(ctx, uri, "tok_r1", decision.CheckInput{ScopeID: authz.RootScopeID, Permission: "app:doc.read"})
	if err != nil || outAfter.Decision != decision.Deny {
		t.Fatalf("R2 disabled account must deny immediately: %+v err=%v", outAfter, err)
	}
	acc.AdminState = domainid.AccountAdminEnabled
	_ = st.UpdateAccount(ctx, acc)

	// R5: HTTP /api/v1/pdp/forward literal match + forged headers rejected.
	h, err := svc.Handler(decision.ForwardRoute{
		URI: uri, Method: http.MethodGet, Path: "/docs/report",
		Target: decision.CheckInput{ScopeID: authz.RootScopeID, Permission: "app:doc.read"},
	})
	if err != nil {
		t.Fatal(err)
	}
	validTLS := makeSPIFFEState(t, uri, time.Now().Add(time.Hour))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/pdp/forward", nil)
	req.TLS = validTLS
	req.Header.Set("Authorization", "Bearer tok_r1")
	req.Header.Set("X-Forwarded-Method", "GET")
	req.Header.Set("X-Forwarded-Uri", "/docs/report")
	req.Header.Set("X-Forwarded-User", "spoofed-admin")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || rec.Header().Get(pdp.DecisionIDHeader) == "" {
		t.Fatalf("forward allow failed: code=%d headers=%v", rec.Code, rec.Header())
	}

	// Non-literal path MUST be forbidden.
	reqWild := httptest.NewRequest(http.MethodGet, "/api/v1/pdp/forward", nil)
	reqWild.TLS = validTLS
	reqWild.Header.Set("Authorization", "Bearer tok_r1")
	reqWild.Header.Set("X-Forwarded-Method", "GET")
	reqWild.Header.Set("X-Forwarded-Uri", "/docs/report/sub")
	recWild := httptest.NewRecorder()
	h.ServeHTTP(recWild, reqWild)
	if recWild.Code != http.StatusForbidden {
		t.Fatalf("non-literal forward path expected 403, got %d", recWild.Code)
	}

	// Expired client cert MUST be rejected (401).
	reqExp := httptest.NewRequest(http.MethodGet, "/api/v1/pdp/forward", nil)
	reqExp.TLS = makeSPIFFEState(t, uri, time.Now().Add(-time.Second))
	reqExp.Header.Set("Authorization", "Bearer tok_r1")
	reqExp.Header.Set("X-Forwarded-Method", "GET")
	reqExp.Header.Set("X-Forwarded-Uri", "/docs/report")
	recExp := httptest.NewRecorder()
	h.ServeHTTP(recExp, reqExp)
	if recExp.Code != http.StatusUnauthorized {
		t.Fatalf("expired cert expected 401, got %d", recExp.Code)
	}

	t.Run("batch uses same configured clock as embedded engine", func(t *testing.T) {
		// For deterministic tests and host-injected clocks, PDP must not replace
		// the engine's configured time with the process wall clock.
		instant := now.Add(-time.Hour)
		expires := instant.Add(time.Minute)
		account, err := st.GetAccount(ctx, "r1", "u1")
		if err != nil {
			t.Fatal(err)
		}
		account.ExpiresAt = &expires
		if err := st.UpdateAccount(ctx, account); err != nil {
			t.Fatal(err)
		}
		samples := 0
		engine := policy.NewEngine(st, nil, policy.WithClock(func() time.Time {
			samples++
			return instant.Add(time.Duration(samples-1) * 2 * time.Minute)
		}))
		clocked, err := pdp.NewStoreService(st, engine, staticStoreAuthn{tokens: map[string]domainid.Principal{
			"tok_r1": {RealmID: "r1", AccountID: "u1"},
		}})
		if err != nil {
			t.Fatal(err)
		}
		q := decision.CheckInput{ScopeID: authz.RootScopeID, Permission: "app:doc.read"}
		got, err := clocked.BatchCheck(ctx, uri, "tok_r1", []decision.CheckInput{q, q})
		if err != nil || len(got) != 2 || got[0].Decision != decision.Allow || got[1].Decision != decision.Allow || samples != 1 {
			t.Fatalf("expected one time sample and two consistent decisions: %+v samples=%d err=%v", got, samples, err)
		}

		// The next request sees the clock cross the expiration boundary.
		out, err := clocked.Check(ctx, uri, "tok_r1", q)
		if err != nil || out.Decision != decision.Deny || samples != 2 {
			t.Fatalf("expected next decision after expiration: %+v samples=%d err=%v", out, samples, err)
		}
	})
}

type recordingRouteAuthority struct{ values []string }

func (a *recordingRouteAuthority) Evaluate(_ context.Context, _, _ string, checks []decision.CheckInput) ([]decision.Decision, int64, error) {
	attrs := checks[0].ResourceAttributes
	a.values = append(a.values, attrs["department"])
	attrs["department"] = "request-local"
	return []decision.Decision{decision.Allow}, 1, nil
}

func TestForwardRouteOwnsConfiguredAttributes(t *testing.T) {
	const uri = "spiffe://example.test/ns/gw/sa/edge"
	a := &recordingRouteAuthority{}
	svc, err := pdp.New(a)
	if err != nil {
		t.Fatal(err)
	}
	attributes := map[string]string{"department": "engineering"}
	h, err := svc.Handler(decision.ForwardRoute{URI: uri, Method: "GET", Path: "/report", Target: decision.CheckInput{
		ScopeID: "root", Permission: "app:doc.read", ResourceID: "report", ResourceType: "document", ResourceAttributes: attributes,
	}})
	if err != nil {
		t.Fatal(err)
	}
	attributes["department"] = "next-config"
	state := makeSPIFFEState(t, uri, time.Now().Add(time.Hour))
	for range 2 {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/pdp/forward", nil)
		req.TLS = state
		req.Header.Set("Authorization", "Bearer subject")
		req.Header.Set("X-Forwarded-Method", "GET")
		req.Header.Set("X-Forwarded-Uri", "/report")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("forward status %d", rec.Code)
		}
	}
	if len(a.values) != 2 || a.values[0] != "engineering" || a.values[1] != "engineering" {
		t.Fatalf("configured attributes changed across evaluations: %v", a.values)
	}
}

func TestStoreAuthorityOwnerIDAndOrphanAttributes(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	now := time.Now().UTC()
	const uri = "spiffe://example.test/ns/gw/sa/edge"

	_ = st.CreateRealm(ctx, domainid.Realm{ID: "r1", Name: "R1", Enabled: true, RootScopeID: authz.RootScopeID, Boundary: []string{"app:*"}, CreatedAt: now, UpdatedAt: now})
	_ = st.CreateAccount(ctx, domainid.Account{ID: "owner", RealmID: "r1", Kind: domainid.AccountKindHuman, Email: "owner@example.test", AdminState: domainid.AccountAdminEnabled, CreatedAt: now, UpdatedAt: now})
	_ = st.CreateAccount(ctx, domainid.Account{ID: "peer", RealmID: "r1", Kind: domainid.AccountKindHuman, Email: "peer@example.test", AdminState: domainid.AccountAdminEnabled, CreatedAt: now, UpdatedAt: now})
	_ = st.CreateClient(ctx, domainid.Client{ID: "gw", RealmID: "r1", Name: "GW", Kind: domainid.ClientKindService, Enabled: true, WorkloadSPIFFEURI: uri, AllowedPermissions: []string{"app:*"}, Revision: 1, CreatedAt: now, UpdatedAt: now})
	_, _ = st.WithPolicyTx(ctx, func(tx store.Store) error {
		_ = tx.UpsertRole(ctx, authz.PolicyRole{
			ID: "r_owner", RealmID: "r1", ScopeID: authz.RootScopeID, Name: "OwnerRead",
			ConditionJSON: `{"field":"resource.owner_id","op":"eq","value":"$subject.id"}`,
			Rules:         map[string]authz.Effect{"app:doc.delete": authz.EffectAllow},
			CreatedAt:     now, UpdatedAt: now,
		})
		_ = tx.UpsertRole(ctx, authz.PolicyRole{
			ID: "r_four_eyes", RealmID: "r1", ScopeID: authz.RootScopeID, Name: "FourEyes",
			ConditionJSON: `{"field":"resource.owner_id","op":"neq","value_ref":"subject.id"}`,
			Rules:         map[string]authz.Effect{"app:doc.approve": authz.EffectAllow},
			CreatedAt:     now, UpdatedAt: now,
		})
		_ = tx.UpsertRole(ctx, authz.PolicyRole{
			ID: "r_no_self", RealmID: "r1", ScopeID: authz.RootScopeID, Name: "NoSelfWrite",
			ConditionJSON: `{"field":"resource.owner_id","op":"eq","value":"$subject.id"}`,
			Rules:         map[string]authz.Effect{"app:doc.publish": authz.EffectDeny},
			CreatedAt:     now, UpdatedAt: now,
		})
		_ = tx.UpsertRole(ctx, authz.PolicyRole{
			ID: "r_pub_base", RealmID: "r1", ScopeID: authz.RootScopeID, Name: "PubBase",
			Rules:     map[string]authz.Effect{"app:doc.publish": authz.EffectAllow},
			CreatedAt: now, UpdatedAt: now,
		})
		for i, u := range []string{"owner", "peer"} {
			for j, rid := range []string{"r_owner", "r_four_eyes", "r_no_self", "r_pub_base"} {
				_ = tx.CreateBinding(ctx, authz.PolicyBinding{
					ID: string(rune('a'+i*10+j)) + "_b", RealmID: "r1", ScopeID: authz.RootScopeID,
					SubjectType: authz.SubjectTypeAccount, SubjectID: u, RoleID: rid, CreatedAt: now,
				})
			}
		}
		return nil
	})
	eng := policy.NewEngine(st, nil)
	authn := staticStoreAuthn{tokens: map[string]domainid.Principal{
		"tok-owner": {RealmID: "r1", AccountID: "owner"},
		"tok-peer":  {RealmID: "r1", AccountID: "peer"},
	}}
	svc, err := pdp.NewStoreService(st, eng, authn)
	if err != nil {
		t.Fatal(err)
	}
	check := func(tok, perm string, attrs map[string]string) decision.Decision {
		out, err := svc.Check(ctx, uri, tok, decision.CheckInput{
			ScopeID: authz.RootScopeID, Permission: perm,
			ResourceType: "doc", ResourceID: "d1", ResourceAttributes: attrs,
		})
		if err != nil {
			t.Fatalf("check %s %s: %v", tok, perm, err)
		}
		return out.Decision
	}
	owned := map[string]string{"owner_id": "owner"}
	if got := check("tok-owner", "app:doc.delete", owned); got != decision.Allow {
		t.Fatalf("owner delete want Allow, got %s", got)
	}
	if got := check("tok-peer", "app:doc.delete", owned); got != decision.Deny {
		t.Fatalf("peer delete want Deny, got %s", got)
	}
	if got := check("tok-owner", "app:doc.approve", owned); got != decision.Deny {
		t.Fatalf("owner self-approve want Deny, got %s", got)
	}
	if got := check("tok-peer", "app:doc.approve", owned); got != decision.Allow {
		t.Fatalf("peer approve want Allow, got %s", got)
	}
	if got := check("tok-owner", "app:doc.publish", owned); got != decision.Deny {
		t.Fatalf("owner explicit DENY want Deny, got %s", got)
	}
	if got := check("tok-peer", "app:doc.publish", owned); got != decision.Allow {
		t.Fatalf("peer publish want Allow, got %s", got)
	}
	// Missing ResourceType/ResourceID with non-empty ResourceAttributes must fail validation.
	if _, err := svc.Check(ctx, uri, "tok-owner", decision.CheckInput{
		ScopeID: authz.RootScopeID, Permission: "app:doc.delete", ResourceAttributes: owned,
	}); !errors.Is(err, decision.ErrInvalid) {
		t.Fatalf("orphan resource_attributes want ErrInvalid, got %v", err)
	}
}

type metricFunc func(op, outcome string)

func (f metricFunc) ObservePDPCheck(op, outcome string) { f(op, outcome) }

func TestNewHTTPHandlerObserveDeciderTrustedDomainsAndMethod405(t *testing.T) {
	st := memory.New()
	eng := policy.NewEngine(st, nil)
	svc, err := pdp.NewStoreService(st, eng, staticStoreAuthn{})
	if err != nil {
		t.Fatal(err)
	}
	var seenOutcomes []string
	obs, err := pdp.ObserveDecider(svc, metricFunc(func(_, outcome string) {
		seenOutcomes = append(seenOutcomes, outcome)
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	h, err := pdp.NewHTTPHandler(obs, pdp.WithHTTPTrustedDomains("trusted.local"))
	if err != nil {
		t.Fatal(err)
	}
	// POST to /api/v1/pdp/forward with valid trusted mTLS + Bearer must return 405 Method Not Allowed.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/pdp/forward", nil)
	req.Header.Set("Authorization", "Bearer tok")
	req.TLS = makeSPIFFEState(t, "spiffe://trusted.local/ns/x/sa/y", time.Now().Add(time.Hour))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/v1/pdp/forward = %d, want 405", rec.Code)
	}
	// Foreign SPIFFE trust domain must be rejected with 403.
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/pdp/forward", nil)
	req2.Header.Set("Authorization", "Bearer tok")
	req2.Header.Set("X-Forwarded-Method", "GET")
	req2.Header.Set("X-Forwarded-Uri", "/ok")
	req2.TLS = makeSPIFFEState(t, "spiffe://evil.local/ns/x/sa/y", time.Now().Add(time.Hour))
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("foreign SPIFFE domain = %d, want 403", rec2.Code)
	}
	if len(seenOutcomes) != 0 {
		t.Errorf("transport rejections reached the decider: %v", seenOutcomes)
	}
}

func TestHTTPCheckJSONContract(t *testing.T) {
	svc, err := pdp.New(stubAuthority{decisions: []decision.Decision{decision.Allow}, rev: 3})
	if err != nil {
		t.Fatal(err)
	}
	h, err := svc.Handler()
	if err != nil {
		t.Fatal(err)
	}
	tlsState := makeSPIFFEState(t, "spiffe://example.test/edge", time.Now().Add(time.Hour))
	const media = "application/json"
	const q = `{"scope_id":"root","permission":"app:doc.read"}`
	for _, tc := range []struct {
		route string
		types []string
		body  string
		want  int
	}{
		{"check", []string{media}, q, http.StatusOK},
		{"check", nil, q, http.StatusUnsupportedMediaType},
		{"check", []string{media, "text/plain"}, q, http.StatusUnsupportedMediaType},
		{"batch-check", []string{media, media}, `{"checks":[` + q + `]}`, http.StatusUnsupportedMediaType},
		{"check", []string{"application/json; charset"}, q, http.StatusUnsupportedMediaType},
		{"check", []string{media}, `{"scope_id":"root","SCOPE_ID":"root","permission":"app:doc.read"}`, http.StatusBadRequest},
		{"batch-check", []string{media}, `{"checks":[` + q + `],"CHECKS":[` + q + `]}`, http.StatusBadRequest},
		{"check", []string{media}, `{"scope_id":"root","permission":"app:doc.read","resource_type":"doc","resource_id":"one","resource_attributes":{"Key":"a","key":"b"}}`, http.StatusOK},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/pdp/"+tc.route, strings.NewReader(tc.body))
		req.TLS = tlsState
		req.Header.Set("Authorization", "Bearer token")
		for _, typ := range tc.types {
			req.Header.Add("Content-Type", typ)
		}
		res := httptest.NewRecorder()
		h.ServeHTTP(res, req)
		if res.Code != tc.want {
			t.Errorf("%s %q %s: status=%d want=%d", tc.route, tc.types, tc.body, res.Code, tc.want)
		}
	}
}
