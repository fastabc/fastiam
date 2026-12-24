package middleware_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/authkit/totp"
	"github.com/fastabc/fastiam/coord"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/httpapi/middleware"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/policy"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/memory"
)

func TestCSRFBlocksHTTPSchemeDowngradeAndSupportsAllowedOrigins(t *testing.T) {
	okNext := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// 1. HTTPS request must reject plain-HTTP Origin of the same host (protocol downgrade).
	sameOrigin := middleware.CSRF(middleware.CSRFConfig{})(okNext)
	rDowngrade := httptest.NewRequest(http.MethodPost, "https://app.example.test/api/x", nil)
	rDowngrade.Host = "app.example.test"
	rDowngrade.AddCookie(&http.Cookie{Name: "__Host-iam_system_session", Value: "tok"})
	rDowngrade.Header.Set("Origin", "http://app.example.test")
	rec := httptest.NewRecorder()
	sameOrigin.ServeHTTP(rec, rDowngrade)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("HTTP->HTTPS downgrade expected 403, got %d", rec.Code)
	}

	// 2. Duplicate Origin or Sec-Fetch-Site headers must be rejected.
	rDup := httptest.NewRequest(http.MethodPost, "https://app.example.test/api/x", nil)
	rDup.Host = "app.example.test"
	rDup.AddCookie(&http.Cookie{Name: "__Host-iam_system_session", Value: "tok"})
	rDup.Header.Add("Origin", "https://app.example.test")
	rDup.Header.Add("Origin", "https://evil.example.test")
	recDup := httptest.NewRecorder()
	sameOrigin.ServeHTTP(recDup, rDup)
	if recDup.Code != http.StatusForbidden {
		t.Fatalf("duplicate Origin expected 403, got %d", recDup.Code)
	}

	// 3. AllowedOrigins must work with browser Sec-Fetch-Site: same-site / cross-site.
	allowMW, err := middleware.NewCSRF(middleware.CSRFConfig{
		AllowedOrigins: []string{"https://ui.example.test"},
	})
	if err != nil {
		t.Fatalf("NewCSRF valid config failed: %v", err)
	}
	allowHandler := allowMW(okNext)
	for _, sfs := range []string{"same-site", "cross-site"} {
		r := httptest.NewRequest(http.MethodPost, "https://api.example.test/api/x", nil)
		r.AddCookie(&http.Cookie{Name: "__Host-iam_system_session", Value: "tok"})
		r.Header.Set("Sec-Fetch-Site", sfs)
		r.Header.Set("Origin", "https://ui.example.test")
		w := httptest.NewRecorder()
		allowHandler.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("AllowedOrigins with Sec-Fetch-Site=%q expected 200, got %d (%s)", sfs, w.Code, w.Body.String())
		}
	}

	// 4. All-invalid AllowedOrigins must fail closed (never degrade to r.Host) and NewCSRF must return error.
	if _, err := middleware.NewCSRF(middleware.CSRFConfig{
		AllowedOrigins: []string{"https://ui.example.test/trailing-slash"},
	}); err == nil {
		t.Fatal("NewCSRF accepted invalid AllowedOrigins entry")
	}
	badAllow := middleware.CSRF(middleware.CSRFConfig{
		AllowedOrigins: []string{"https://ui.example.test/trailing-slash"},
	})(okNext)
	rBad := httptest.NewRequest(http.MethodPost, "https://app.example.test/api/x", nil)
	rBad.Host = "app.example.test"
	rBad.AddCookie(&http.Cookie{Name: "__Host-iam_system_session", Value: "tok"})
	rBad.Header.Set("Origin", "https://app.example.test")
	wBad := httptest.NewRecorder()
	badAllow.ServeHTTP(wBad, rBad)
	if wBad.Code != http.StatusForbidden {
		t.Fatalf("all-invalid AllowedOrigins degraded to fail-open, got %d", wBad.Code)
	}
}

type failingSessionStore struct {
	store.Store
	failGetSession bool
}

func (f *failingSessionStore) GetSessionByTokenHash(ctx context.Context, tokenHash string) (domainid.Session, error) {
	if f.failGetSession {
		return domainid.Session{}, errors.New("backend db connection reset")
	}
	return f.Store.GetSessionByTokenHash(ctx, tokenHash)
}

type failingEphemeralCoord struct {
	coord.EphemeralStore
	failGetDel bool
}

func (f *failingEphemeralCoord) GetAndDelete(ctx context.Context, namespace, key string) ([]byte, bool, error) {
	if f.failGetDel {
		return nil, false, errors.New("redis connection refused")
	}
	return f.EphemeralStore.GetAndDelete(ctx, namespace, key)
}

func TestAuthenticateRequirePermissionAndStepUpSecurityPaths(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	mem := memory.New()
	st := &failingSessionStore{Store: mem}
	memCoord := coord.NewMemory(1024)
	ec := &failingEphemeralCoord{EphemeralStore: memCoord.Ephemeral()}

	auth, err := iam.NewAuthService(st, nil, iam.AuthConfig{
		SigningKeyID:  "k1",
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		Hasher:        password.PBKDF2Hasher{Iterations: 1000},
		Ephemeral:     ec,
		Limiter:       memCoord.Limiter(),
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := auth.BootstrapSystemOwner(ctx, "owner@example.test", "StrongPass-2026!", "Owner")
	if err != nil {
		t.Fatal(err)
	}
	login, err := auth.Login(ctx, domainid.LoginInput{
		RealmID: domainid.SystemRealmID, Identifier: owner.Email, Password: "StrongPass-2026!", HTTPS: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	pat, _, err := auth.IssuePAT(ctx, domainid.TokenSpec{
		RealmID: domainid.SystemRealmID, AccountID: owner.ID, Name: "read-only", Permissions: []string{"app:doc.read"},
	})
	if err != nil {
		t.Fatal(err)
	}

	okNext := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	allowed := domainid.NewRealmSet(domainid.SystemRealmID)

	// 1. Authenticate: nil auth -> 503, optional anonymous -> 200, required anonymous -> 401, store error -> 503 (NOT 401).
	recNil := httptest.NewRecorder()
	middleware.Authenticate(nil, allowed, true)(okNext).ServeHTTP(recNil, httptest.NewRequest(http.MethodGet, "/", nil))
	if recNil.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil auth expected 503, got %d", recNil.Code)
	}
	recOpt := httptest.NewRecorder()
	middleware.Authenticate(auth, allowed, false)(okNext).ServeHTTP(recOpt, httptest.NewRequest(http.MethodGet, "/", nil))
	if recOpt.Code != http.StatusOK {
		t.Fatalf("optional anonymous expected 200, got %d", recOpt.Code)
	}
	recAnon := httptest.NewRecorder()
	middleware.Authenticate(auth, allowed, true)(okNext).ServeHTTP(recAnon, httptest.NewRequest(http.MethodGet, "/", nil))
	if recAnon.Code != http.StatusUnauthorized {
		t.Fatalf("required anonymous expected 401, got %d", recAnon.Code)
	}

	st.failGetSession = true
	reqDBErr := httptest.NewRequest(http.MethodGet, "/", nil)
	reqDBErr.Header.Set("Authorization", "Bearer "+login.Token)
	recDBErr := httptest.NewRecorder()
	middleware.Authenticate(auth, allowed, true)(okNext).ServeHTTP(recDBErr, reqDBErr)
	st.failGetSession = false
	if recDBErr.Code != http.StatusServiceUnavailable {
		t.Fatalf("F-ROB-01: backend store error must return 503, got %d (%s)", recDBErr.Code, recDBErr.Body.String())
	}

	// 2. RequirePermission: unauthenticated -> 401, nil engine -> 503, bad target -> 400, allow -> 200, deny -> 403.
	eng := policy.NewEngine(mem, nil)
	recUnauth := httptest.NewRecorder()
	middleware.RequirePermission(eng, "iam:accounts.read", nil)(okNext).ServeHTTP(recUnauth, httptest.NewRequest(http.MethodGet, "/", nil))
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("RequirePermission unauthenticated expected 401, got %d", recUnauth.Code)
	}

	authn := middleware.Authenticate(auth, allowed, true)
	reqWithTok := func() *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Authorization", "Bearer "+login.Token)
		return r
	}
	recNilEng := httptest.NewRecorder()
	authn(middleware.RequirePermission(nil, "iam:accounts.read", nil)(okNext)).ServeHTTP(recNilEng, reqWithTok())
	if recNilEng.Code != http.StatusServiceUnavailable {
		t.Fatalf("RequirePermission nil engine expected 503, got %d", recNilEng.Code)
	}
	recBadTarget := httptest.NewRecorder()
	authn(middleware.RequirePermission(eng, "iam:accounts.read", func(*http.Request) (authz.EvalTarget, error) {
		return authz.EvalTarget{}, errors.New("bad scope")
	})(okNext)).ServeHTTP(recBadTarget, reqWithTok())
	if recBadTarget.Code != http.StatusBadRequest {
		t.Fatalf("RequirePermission bad target expected 400, got %d", recBadTarget.Code)
	}
	recAllow := httptest.NewRecorder()
	authn(middleware.RequirePermission(eng, "iam:accounts.read", nil)(okNext)).ServeHTTP(recAllow, reqWithTok())
	if recAllow.Code != http.StatusOK {
		t.Fatalf("RequirePermission allow expected 200, got %d (%s)", recAllow.Code, recAllow.Body.String())
	}
	// PAT limited to app:doc.read must be denied on iam:accounts.read.
	reqPAT := httptest.NewRequest(http.MethodGet, "/", nil)
	reqPAT.Header.Set("Authorization", "Bearer "+pat)
	recDeny := httptest.NewRecorder()
	authn(middleware.RequirePermission(eng, "iam:accounts.read", nil)(okNext)).ServeHTTP(recDeny, reqPAT)
	if recDeny.Code != http.StatusForbidden {
		t.Fatalf("RequirePermission deny expected 403, got %d", recDeny.Code)
	}

	// RequireAny empty list -> 403.
	recEmptyAny := httptest.NewRecorder()
	authn(middleware.RequireAny(eng, nil)(okNext)).ServeHTTP(recEmptyAny, reqWithTok())
	if recEmptyAny.Code != http.StatusForbidden {
		t.Fatalf("RequireAny empty expected 403, got %d", recEmptyAny.Code)
	}

	// 3. StepUp middleware: PAT rejected (401), nil auth (503), missing proof (403), password proof (200 once, replay 403), TOTP required (403 -> 200), ephemeral store error (503).
	stepUpPwd := authn(middleware.StepUp(auth, "acct.revoke", func(*http.Request) string { return "t1" }, false)(okNext))
	stepUpTOTP := authn(middleware.StepUp(auth, "acct.revoke", func(*http.Request) string { return "t1" }, true)(okNext))

	recStepPAT := httptest.NewRecorder()
	stepUpPwd.ServeHTTP(recStepPAT, reqPAT)
	if recStepPAT.Code != http.StatusUnauthorized {
		t.Fatalf("StepUp with PAT expected 401, got %d", recStepPAT.Code)
	}
	recStepNil := httptest.NewRecorder()
	authn(middleware.StepUp(nil, "acct.revoke", nil, false)(okNext)).ServeHTTP(recStepNil, reqWithTok())
	if recStepNil.Code != http.StatusServiceUnavailable {
		t.Fatalf("StepUp nil auth expected 503, got %d", recStepNil.Code)
	}
	recStepMissing := httptest.NewRecorder()
	stepUpPwd.ServeHTTP(recStepMissing, reqWithTok())
	if recStepMissing.Code != http.StatusForbidden || !strings.Contains(recStepMissing.Body.String(), "ERR_STEP_UP_REQUIRED") {
		t.Fatalf("StepUp missing proof expected 403 ERR_STEP_UP_REQUIRED, got %d (%s)", recStepMissing.Code, recStepMissing.Body.String())
	}

	pSess := domainid.Principal{
		RealmID: domainid.SystemRealmID, AccountID: owner.ID, Kind: domainid.AccountKindHuman,
		CredentialKind: domainid.AuthenticatedSession, SessionID: login.Session.ID,
	}
	proofPwd, err := auth.IssueStepUpToken(ctx, iam.StepUpInput{
		Principal: pSess, Action: "acct.revoke", TargetID: "t1", Password: "StrongPass-2026!",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Ephemeral store error returns 503 (never leaks internal error or misclassifies as 403).
	ec.failGetDel = true
	reqStepErr := reqWithTok()
	reqStepErr.Header.Set(iam.StepUpHeader, proofPwd.Proof)
	recStepErr := httptest.NewRecorder()
	stepUpPwd.ServeHTTP(recStepErr, reqStepErr)
	ec.failGetDel = false
	if recStepErr.Code != http.StatusServiceUnavailable || strings.Contains(recStepErr.Body.String(), "redis") {
		t.Fatalf("StepUp ephemeral failure expected redacted 503, got %d (%s)", recStepErr.Code, recStepErr.Body.String())
	}

	// Valid password proof works once, then replay returns 403.
	reqStepOK := reqWithTok()
	reqStepOK.Header.Set(iam.StepUpHeader, proofPwd.Proof)
	recStepOK := httptest.NewRecorder()
	stepUpPwd.ServeHTTP(recStepOK, reqStepOK)
	if recStepOK.Code != http.StatusOK {
		t.Fatalf("StepUp valid password proof expected 200, got %d (%s)", recStepOK.Code, recStepOK.Body.String())
	}
	recStepReplay := httptest.NewRecorder()
	stepUpPwd.ServeHTTP(recStepReplay, reqStepOK)
	if recStepReplay.Code != http.StatusForbidden {
		t.Fatalf("StepUp replay expected 403, got %d", recStepReplay.Code)
	}

	// Password-only proof issued before MFA is enabled is rejected when requireTOTP=true; TOTP proof accepted.
	proofPwd2, err := auth.IssueStepUpToken(ctx, iam.StepUpInput{
		Principal: pSess, Action: "acct.revoke", TargetID: "t1", Password: "StrongPass-2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	reqPwdOnTOTP := reqWithTok()
	reqPwdOnTOTP.Header.Set(iam.StepUpHeader, proofPwd2.Proof)
	recPwdOnTOTP := httptest.NewRecorder()
	stepUpTOTP.ServeHTTP(recPwdOnTOTP, reqPwdOnTOTP)
	if recPwdOnTOTP.Code != http.StatusForbidden {
		t.Fatalf("password proof on requireTOTP expected 403, got %d", recPwdOnTOTP.Code)
	}

	setup, err := auth.SetupTOTP(ctx, domainid.SystemRealmID, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	code1, err := totp.GenerateCode(setup.Secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.EnableTOTP(ctx, domainid.SystemRealmID, owner.ID, setup.Secret, code1); err != nil {
		t.Fatal(err)
	}

	now = now.Add(time.Minute)
	code2, err := totp.GenerateCode(setup.Secret, now)
	if err != nil {
		t.Fatal(err)
	}
	proofTOTP, err := auth.IssueStepUpToken(ctx, iam.StepUpInput{
		Principal: pSess, Method: "totp", Action: "acct.revoke", TargetID: "t1", TOTPCode: code2,
	})
	if err != nil {
		t.Fatal(err)
	}
	reqTOTP := reqWithTok()
	reqTOTP.Header.Set(iam.StepUpHeader, proofTOTP.Proof)
	recTOTP := httptest.NewRecorder()
	stepUpTOTP.ServeHTTP(recTOTP, reqTOTP)
	if recTOTP.Code != http.StatusOK {
		t.Fatalf("TOTP step-up expected 200, got %d (%s)", recTOTP.Code, recTOTP.Body.String())
	}
}
