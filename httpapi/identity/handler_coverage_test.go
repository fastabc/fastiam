package identity_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/authkit/totp"
	"github.com/fastabc/fastiam/coord"
	domainid "github.com/fastabc/fastiam/domain/identity"
	httpid "github.com/fastabc/fastiam/httpapi/identity"
	"github.com/fastabc/fastiam/httpapi/middleware"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/memory"
)

type errInjectStore struct {
	store.Store
	failListSessions bool
}

func (s *errInjectStore) ListAccountSessions(ctx context.Context, realmID, accountID string) ([]domainid.Session, error) {
	if s.failListSessions {
		return nil, errors.New("secret-sql-driver-failure: password=leaked")
	}
	return s.Store.ListAccountSessions(ctx, realmID, accountID)
}

func TestIdentityHandlerRegisterLogoutMFAStepUpAndErrorRedaction(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	mem := memory.New()
	st := &errInjectStore{Store: mem}
	c := coord.NewMemory(1024)
	auth, err := iam.NewAuthService(st, nil, iam.AuthConfig{
		SigningKeyID:       "k1",
		SigningSecret:      []byte("0123456789abcdef0123456789abcdef"),
		EncryptionKeyID:    "ek1",
		EncryptionKey:      bytes.Repeat([]byte{0x02}, 32),
		Hasher:             password.PBKDF2Hasher{Iterations: 1000},
		Ephemeral:          c.Ephemeral(),
		Limiter:            c.Limiter(),
		Now:                func() time.Time { return now },
		AllowLoopbackOAuth: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := auth.BootstrapSystemOwner(ctx, "owner@example.test", "StrongPass-2026!", "Owner"); err != nil {
		t.Fatal(err)
	}
	h, err := httpid.NewHandler(httpid.Config{RealmID: domainid.SystemRealmID, Auth: auth})
	if err != nil {
		t.Fatal(err)
	}

	// Constructor validation.
	if _, err := httpid.NewHandler(httpid.Config{}); err == nil {
		t.Fatal("expected error for empty handler config")
	}
	if _, err := httpid.NewHandler(httpid.Config{RealmID: domainid.SystemRealmID, Auth: auth, OAuthLinkReturnURL: "https://evil.test"}); err == nil {
		t.Fatal("expected error for absolute OAuthLinkReturnURL")
	}

	if _, err := httpid.NewHandler(httpid.Config{
		RealmID: domainid.SystemRealmID, Auth: auth,
		CSRF: middleware.CSRFConfig{AllowedOrigins: []string{"https://iam.example.test", "not an origin"}},
	}); err == nil {
		t.Fatal("expected malformed CSRF origin to fail at mount time")
	}

	// 1. /auth/register disabled -> 403 ERR_REGISTRATION_DISABLED.
	regBody := `{"email":"alice@example.test","display_name":"Alice","password":"StrongPass-2026!"}`
	reqRegDis := httptest.NewRequest(http.MethodPost, "https://iam.example.test/auth/register", strings.NewReader(regBody))
	reqRegDis.Header.Set("Content-Type", "application/json")
	recRegDis := httptest.NewRecorder()
	h.ServeHTTP(recRegDis, reqRegDis)
	if recRegDis.Code != http.StatusForbidden || !strings.Contains(recRegDis.Body.String(), "ERR_REGISTRATION_DISABLED") {
		t.Fatalf("register disabled: code=%d body=%s", recRegDis.Code, recRegDis.Body.String())
	}

	// Enable self-registration -> 201 Created, duplicate -> 409 ERR_CONFLICT, invalid email -> 400, >16 KiB -> 413.
	rm, err := mem.GetRealm(ctx, domainid.SystemRealmID)
	if err != nil {
		t.Fatal(err)
	}
	rm.AuthPolicy.SelfRegisterEnabled = true
	if _, err := auth.Realms().UpdateRealm(ctx, rm); err != nil {
		t.Fatal(err)
	}

	reqReg := httptest.NewRequest(http.MethodPost, "https://iam.example.test/auth/register", strings.NewReader(regBody))
	reqReg.Header.Set("Content-Type", "application/json")
	recReg := httptest.NewRecorder()
	h.ServeHTTP(recReg, reqReg)
	if recReg.Code != http.StatusCreated {
		t.Fatalf("register enabled: code=%d body=%s", recReg.Code, recReg.Body.String())
	}
	var regResp struct {
		Token   string           `json:"token"`
		Session domainid.Session `json:"session"`
		Account domainid.Account `json:"account"`
	}
	if err := json.Unmarshal(recReg.Body.Bytes(), &regResp); err != nil || regResp.Token == "" {
		t.Fatalf("invalid register response: %s", recReg.Body.String())
	}

	reqRegDup := httptest.NewRequest(http.MethodPost, "https://iam.example.test/auth/register", strings.NewReader(regBody))
	reqRegDup.Header.Set("Content-Type", "application/json")
	recRegDup := httptest.NewRecorder()
	h.ServeHTTP(recRegDup, reqRegDup)
	if recRegDup.Code != http.StatusConflict || !strings.Contains(recRegDup.Body.String(), "ERR_CONFLICT") {
		t.Fatalf("duplicate register expected 409 ERR_CONFLICT, got %d (%s)", recRegDup.Code, recRegDup.Body.String())
	}

	reqRegBadEmail := httptest.NewRequest(http.MethodPost, "https://iam.example.test/auth/register", strings.NewReader(`{"email":"not-an-email","password":"StrongPass-2026!"}`))
	reqRegBadEmail.Header.Set("Content-Type", "application/json")
	recRegBadEmail := httptest.NewRecorder()
	h.ServeHTTP(recRegBadEmail, reqRegBadEmail)
	if recRegBadEmail.Code != http.StatusBadRequest {
		t.Fatalf("invalid email expected 400, got %d (%s)", recRegBadEmail.Code, recRegBadEmail.Body.String())
	}

	reqTooLarge := httptest.NewRequest(http.MethodPost, "https://iam.example.test/auth/register", strings.NewReader(`{"email":"`+strings.Repeat("a", 20<<10)+`@example.test","password":"StrongPass-2026!"}`))
	reqTooLarge.Header.Set("Content-Type", "application/json")
	recTooLarge := httptest.NewRecorder()
	h.ServeHTTP(recTooLarge, reqTooLarge)
	if recTooLarge.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body expected 413, got %d (%s)", recTooLarge.Code, recTooLarge.Body.String())
	}

	// 2. GET /auth/sessions and /auth/tokens list + internal error redaction (503).
	reqSess := httptest.NewRequest(http.MethodGet, "https://iam.example.test/auth/sessions", nil)
	reqSess.Header.Set("Authorization", "Bearer "+regResp.Token)
	recSess := httptest.NewRecorder()
	h.ServeHTTP(recSess, reqSess)
	if recSess.Code != http.StatusOK || !strings.Contains(recSess.Body.String(), regResp.Session.ID) {
		t.Fatalf("list sessions failed: code=%d body=%s", recSess.Code, recSess.Body.String())
	}

	// Exercise the public listener, real authentication and empty in-memory store.
	server := httptest.NewServer(h)
	defer server.Close()
	reqToks, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/auth/tokens", nil)
	if err != nil {
		t.Fatal(err)
	}
	reqToks.Header.Set("Authorization", "Bearer "+regResp.Token)
	respToks, err := server.Client().Do(reqToks)
	if err != nil {
		t.Fatal(err)
	}
	defer respToks.Body.Close()
	var tokenPage struct{ Items []domainid.Credential }
	if err := json.NewDecoder(respToks.Body).Decode(&tokenPage); err != nil ||
		respToks.StatusCode != http.StatusOK || tokenPage.Items == nil || len(tokenPage.Items) != 0 {
		t.Fatalf("fresh account tokens: expected 200 with an empty array, got status=%d items=%#v err=%v", respToks.StatusCode, tokenPage.Items, err)
	}

	st.failListSessions = true
	recSessErr := httptest.NewRecorder()
	h.ServeHTTP(recSessErr, reqSess)
	st.failListSessions = false
	if recSessErr.Code != http.StatusServiceUnavailable || strings.Contains(recSessErr.Body.String(), "secret-sql") {
		t.Fatalf("F-SEC-10 internal error leaked or wrong status: code=%d body=%s", recSessErr.Code, recSessErr.Body.String())
	}

	// 3. POST /auth/step-up with password (before MFA enrollment) succeeds.
	reqStepPwd := httptest.NewRequest(http.MethodPost, "https://iam.example.test/auth/step-up",
		strings.NewReader(`{"action":"delete.key","target_id":"k1","password":"StrongPass-2026!"}`))
	reqStepPwd.Header.Set("Authorization", "Bearer "+regResp.Token)
	reqStepPwd.Header.Set("Content-Type", "application/json")
	recStepPwd := httptest.NewRecorder()
	h.ServeHTTP(recStepPwd, reqStepPwd)
	if recStepPwd.Code != http.StatusOK || !strings.Contains(recStepPwd.Body.String(), `"proof"`) {
		t.Fatalf("step-up password failed: %d %s", recStepPwd.Code, recStepPwd.Body.String())
	}

	// 4. MFA enroll -> confirm -> password-only step-up requires TOTP -> TOTP step-up -> disable lifecycle.
	reqEnroll := httptest.NewRequest(http.MethodPost, "https://iam.example.test/auth/mfa/enroll", nil)
	reqEnroll.Header.Set("Authorization", "Bearer "+regResp.Token)
	recEnroll := httptest.NewRecorder()
	h.ServeHTTP(recEnroll, reqEnroll)
	if recEnroll.Code != http.StatusOK {
		t.Fatalf("mfa enroll failed: %d %s", recEnroll.Code, recEnroll.Body.String())
	}
	var enrollResp struct {
		Secret     string `json:"secret"`
		OtpauthURI string `json:"otpauth_uri"`
	}
	if err := json.Unmarshal(recEnroll.Body.Bytes(), &enrollResp); err != nil || enrollResp.Secret == "" {
		t.Fatalf("invalid enroll resp: %s", recEnroll.Body.String())
	}
	code1, err := totp.GenerateCode(enrollResp.Secret, now)
	if err != nil {
		t.Fatal(err)
	}
	reqConfirm := httptest.NewRequest(http.MethodPost, "https://iam.example.test/auth/mfa/confirm",
		strings.NewReader(`{"secret":"`+enrollResp.Secret+`","code":"`+code1+`"}`))
	reqConfirm.Header.Set("Authorization", "Bearer "+regResp.Token)
	reqConfirm.Header.Set("Content-Type", "application/json")
	recConfirm := httptest.NewRecorder()
	h.ServeHTTP(recConfirm, reqConfirm)
	if recConfirm.Code != http.StatusOK || !strings.Contains(recConfirm.Body.String(), "recovery_codes") {
		t.Fatalf("mfa confirm failed: %d %s", recConfirm.Code, recConfirm.Body.String())
	}

	// Password-only step-up after MFA enabled must require TOTP (401 ERR_TOTP_REQUIRED).
	reqStepNeedTOTP := httptest.NewRequest(http.MethodPost, "https://iam.example.test/auth/step-up",
		strings.NewReader(`{"action":"delete.key","target_id":"k1","password":"StrongPass-2026!"}`))
	reqStepNeedTOTP.Header.Set("Authorization", "Bearer "+regResp.Token)
	reqStepNeedTOTP.Header.Set("Content-Type", "application/json")
	recStepNeedTOTP := httptest.NewRecorder()
	h.ServeHTTP(recStepNeedTOTP, reqStepNeedTOTP)
	if recStepNeedTOTP.Code != http.StatusUnauthorized || !strings.Contains(recStepNeedTOTP.Body.String(), "ERR_TOTP_REQUIRED") {
		t.Fatalf("step-up password with MFA enabled expected 401 ERR_TOTP_REQUIRED, got %d (%s)", recStepNeedTOTP.Code, recStepNeedTOTP.Body.String())
	}

	now = now.Add(time.Minute)
	code2, err := totp.GenerateCode(enrollResp.Secret, now)
	if err != nil {
		t.Fatal(err)
	}
	reqStepTOTP := httptest.NewRequest(http.MethodPost, "https://iam.example.test/auth/step-up",
		strings.NewReader(`{"method":"totp","action":"delete.key","target_id":"k1","totp_code":"`+code2+`"}`))
	reqStepTOTP.Header.Set("Authorization", "Bearer "+regResp.Token)
	reqStepTOTP.Header.Set("Content-Type", "application/json")
	recStepTOTP := httptest.NewRecorder()
	h.ServeHTTP(recStepTOTP, reqStepTOTP)
	if recStepTOTP.Code != http.StatusOK || !strings.Contains(recStepTOTP.Body.String(), `"proof"`) {
		t.Fatalf("step-up totp failed: %d %s", recStepTOTP.Code, recStepTOTP.Body.String())
	}

	// A required-MFA realm rejects disabling MFA as policy denial, not service failure.
	rm.AuthPolicy.MFAMode = domainid.MFAModeRequired
	if _, err := auth.Realms().UpdateRealm(ctx, rm); err != nil {
		t.Fatal(err)
	}
	reqRequired := httptest.NewRequest(http.MethodPost, "https://iam.example.test/auth/mfa/disable", strings.NewReader(`{"code":"000000"}`))
	reqRequired.Header.Set("Authorization", "Bearer "+regResp.Token)
	recRequired := httptest.NewRecorder()
	h.ServeHTTP(recRequired, reqRequired)
	if recRequired.Code != http.StatusForbidden || !strings.Contains(recRequired.Body.String(), "ERR_FORBIDDEN") {
		t.Fatalf("mandatory MFA policy returned %d, want 403 ERR_FORBIDDEN", recRequired.Code)
	}
	rm.AuthPolicy.MFAMode = domainid.MFAModeOptional
	if _, err := auth.Realms().UpdateRealm(ctx, rm); err != nil {
		t.Fatal(err)
	}

	// Disable MFA with fresh TOTP code.
	now = now.Add(time.Minute)
	code3, err := totp.GenerateCode(enrollResp.Secret, now)
	if err != nil {
		t.Fatal(err)
	}
	reqDisMFA := httptest.NewRequest(http.MethodPost, "https://iam.example.test/auth/mfa/disable",
		strings.NewReader(`{"code":"`+code3+`"}`))
	reqDisMFA.Header.Set("Authorization", "Bearer "+regResp.Token)
	reqDisMFA.Header.Set("Content-Type", "application/json")
	recDisMFA := httptest.NewRecorder()
	h.ServeHTTP(recDisMFA, reqDisMFA)
	if recDisMFA.Code != http.StatusNoContent {
		t.Fatalf("mfa disable failed: %d %s", recDisMFA.Code, recDisMFA.Body.String())
	}

	// 5. POST /auth/logout via X-API-Key must actually revoke session and emit cleared cookie (F-SEC-10).
	reqLogout := httptest.NewRequest(http.MethodPost, "https://iam.example.test/auth/logout", nil)
	reqLogout.Header.Set("X-API-Key", regResp.Token)
	recLogout := httptest.NewRecorder()
	h.ServeHTTP(recLogout, reqLogout)
	if recLogout.Code != http.StatusNoContent {
		t.Fatalf("logout via X-API-Key expected 204, got %d (%s)", recLogout.Code, recLogout.Body.String())
	}
	reqMeAfter := httptest.NewRequest(http.MethodGet, "https://iam.example.test/auth/me", nil)
	reqMeAfter.Header.Set("X-API-Key", regResp.Token)
	recMeAfter := httptest.NewRecorder()
	h.ServeHTTP(recMeAfter, reqMeAfter)
	if recMeAfter.Code != http.StatusUnauthorized {
		t.Fatalf("session must be revoked after X-API-Key logout, got %d", recMeAfter.Code)
	}

	// 6. Rate-limited login returns 429 with Retry-After header.
	var saw429 bool
	for i := 0; i < 30; i++ {
		r := httptest.NewRequest(http.MethodPost, "https://iam.example.test/auth/login",
			strings.NewReader(`{"identifier":"owner@example.test","password":"wrong-password"}`))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "198.51.100.42:12345"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code == http.StatusTooManyRequests {
			if w.Header().Get("Retry-After") == "" {
				t.Fatal("429 response missing Retry-After header")
			}
			saw429 = true
			break
		}
	}
	if !saw429 {
		t.Fatal("expected 429 rate-limit response on repeated failed logins")
	}

	// 7. POST /auth/oauth/links/{provider}/callback rejects oversized (>64 KiB) form_post body.
	if _, err := auth.IdPs().UpsertOAuthProvider(ctx, domainid.SystemRealmID, iam.OAuthIdPInput{
		ID: "apple", Name: "Apple", Kind: domainid.IdPKindApple, Enabled: true,
		Config: iam.OAuthIdPConfig{ClientID: "com.example.app", ClientSecret: "fake-jwt-secret"},
	}); err != nil {
		t.Fatal(err)
	}
	hugeForm := url.Values{"code": {"abc"}, "state": {"st"}, "user": {strings.Repeat("x", 70<<10)}}.Encode()
	reqAppleHuge := httptest.NewRequest(http.MethodPost, "https://iam.example.test/auth/oauth/links/apple/callback", strings.NewReader(hugeForm))
	reqAppleHuge.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recAppleHuge := httptest.NewRecorder()
	h.ServeHTTP(recAppleHuge, reqAppleHuge)
	if recAppleHuge.Code != http.StatusSeeOther || !strings.Contains(recAppleHuge.Header().Get("Location"), "oauth_link_error=invalid_callback") {
		t.Fatalf("oversized Apple form_post expected invalid_callback redirect, got %d loc=%q", recAppleHuge.Code, recAppleHuge.Header().Get("Location"))
	}
}
