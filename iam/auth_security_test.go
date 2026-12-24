package iam_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastiam/store/memory"
	"github.com/fastabc/fastiam/authkit/oauth2"
	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/authkit/totp"

	identity "github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
)

func testAuthConfig() identity.AuthConfig {
	return identity.AuthConfig{
		SigningKeyID:   "k1",
		SigningSecret:  []byte("test-signing-secret-0123456789abcdef0123456789"),
		TOTPIssuer:     "FastIAMTest",
		LoginRateLimit: 100,
	}
}

func fastTestAuthConfig(nowFn func() time.Time) identity.AuthConfig {
	cfg := testAuthConfig()
	cfg.Hasher = password.PBKDF2Hasher{Iterations: 1000}
	cfg.Now = nowFn
	return cfg
}

type authFixture struct {
	t   *testing.T
	ctx context.Context
	st  *memory.Store
	svc *identity.AuthService
	now time.Time
}

func newAuthFixture(t *testing.T, mutateCfg ...func(*identity.AuthConfig)) *authFixture {
	t.Helper()
	f := &authFixture{t: t, ctx: context.Background(), st: memory.New(), now: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)}
	cfg := fastTestAuthConfig(func() time.Time { return f.now })
	for _, fn := range mutateCfg {
		fn(&cfg)
	}
	svc, err := identity.NewAuthService(f.st, nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.svc = svc
	return f
}

func (f *authFixture) bootstrapOwner(email, pass, name string) domainid.Account {
	f.t.Helper()
	owner, _, err := f.svc.BootstrapSystemOwner(f.ctx, email, pass, name)
	if err != nil {
		f.t.Fatal(err)
	}
	return owner
}

func (f *authFixture) ensureSystemRealm() {
	f.t.Helper()
	if _, err := f.svc.Realms().EnsureSystemRealm(f.ctx, ""); err != nil {
		f.t.Fatal(err)
	}
}

func (f *authFixture) createRealm(id, rootScope string, boundary []string, selfReg bool, defaultRoles ...string) domainid.Realm {
	f.t.Helper()
	_ = f.st.CreateScopeNode(f.ctx, authz.ScopeNode{ID: authz.RootScopeID, Kind: "platform", Slug: "root", Name: "Root"})
	if err := f.st.CreateScopeNode(f.ctx, authz.ScopeNode{
		ID: rootScope, ParentID: authz.RootScopeID, Path: "/root/" + rootScope, Depth: 1, Kind: "org", Slug: id, Name: id,
	}); err != nil && !errors.Is(err, domain.ErrConflict) {
		f.t.Fatal(err)
	}
	pol := domainid.DefaultAuthPolicy()
	pol.SelfRegisterEnabled = selfReg
	pol.DefaultRoleIDs = defaultRoles
	rm, err := f.svc.Realms().CreateRealm(f.ctx, domainid.RealmSpec{
		ID: id, Name: id, RootScopeID: rootScope, Boundary: boundary, AuthPolicy: &pol,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return rm
}

func TestBootstrapIdempotencyCrossRealm401CookiesAndKeyRotation(t *testing.T) {
	f := newAuthFixture(t)
	ctx := f.ctx

	owner1, created1, err := f.svc.BootstrapSystemOwner(ctx, "admin@fastdash.local", "AdminPass-2026!", "System Admin")
	if err != nil || !created1 || owner1.RealmID != domainid.SystemRealmID {
		t.Fatalf("first bootstrap: created=%v acc=%+v err=%v", created1, owner1, err)
	}
	if rootNode, err := f.st.GetScopeNode(ctx, authz.RootScopeID); err != nil || rootNode.Kind != "platform" {
		t.Fatalf("root scope Kind: %+v err=%v", rootNode, err)
	}
	owner2, created2, err := f.svc.BootstrapSystemOwner(ctx, "admin@fastdash.local", "AdminPass-2026!", "System Admin")
	if err != nil || created2 || owner2.ID != owner1.ID {
		t.Fatalf("second bootstrap not idempotent: created=%v acc=%+v err=%v", created2, owner2, err)
	}

	f.createRealm("customers", "scope_cust", []string{"orders:items.read"}, true)

	sysRes, err := f.svc.Login(ctx, domainid.LoginInput{
		RealmID: domainid.SystemRealmID, Identifier: "admin@fastdash.local", Password: "AdminPass-2026!",
		IP: "198.51.100.5", UserAgent: "TestBrowser/1.0", HTTPS: true,
	})
	if err != nil {
		t.Fatalf("system login: %v", err)
	}
	if sysRes.Cookie == nil || sysRes.Cookie.Path != "/" || !sysRes.Cookie.Secure || !sysRes.Cookie.HttpOnly || sysRes.Cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected system cookie: %+v", sysRes.Cookie)
	}

	custRes, err := f.svc.SelfRegister(ctx, "customers", identity.SelfRegisterInput{
		Email: "buyer@example.com", Password: "BuyerPass-2026!",
	}, domain.RequestMeta{IP: "198.51.100.9", HTTPS: false})
	if err != nil || custRes.Cookie.Secure {
		t.Fatalf("customer SelfRegister: err=%v secure=%v", err, custRes.Cookie != nil && custRes.Cookie.Secure)
	}

	for _, tc := range []struct {
		name    string
		token   string
		wantID  string
		wantErr error
	}{{"valid-system", sysRes.Token, owner1.ID, nil}, {"cross-realm", custRes.Token, "", identity.ErrRealmMismatch}} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/realms", nil)
		req.Header.Set("Authorization", "Bearer "+tc.token)
		p, present, err := f.svc.AuthenticateAllowedRealms(req, domainid.NewRealmSet(domainid.SystemRealmID))
		if !present || !errors.Is(err, tc.wantErr) || p.AccountID != tc.wantID {
			t.Fatalf("%s: present=%v account=%q err=%v", tc.name, present, p.AccountID, err)
		}
	}

	if pSys, err := f.svc.AuthenticateAnyToken(ctx, sysRes.Token); err != nil || pSys.RealmID != domainid.SystemRealmID || pSys.AccountID != owner1.ID {
		t.Fatalf("AuthenticateAnyToken system: %+v err=%v", pSys, err)
	}
	if pCust, err := f.svc.AuthenticateAnyToken(ctx, custRes.Token); err != nil || pCust.RealmID != "customers" || pCust.AccountID != custRes.Account.ID {
		t.Fatalf("AuthenticateAnyToken customers: %+v err=%v", pCust, err)
	}

	// PAT ceiling validation, cross-realm rejection, key rotation, and revocation.
	if _, _, err := f.svc.IssuePAT(ctx, domainid.TokenSpec{RealmID: "customers", AccountID: custRes.Account.ID, Name: "broken", ScopeID: "scope_cust"}); !errors.Is(err, identity.ErrInvalidToken) {
		t.Fatalf("scoped PAT with empty perms: %v", err)
	}
	unboundedPAT, _, err := f.svc.IssuePAT(ctx, domainid.TokenSpec{RealmID: "customers", AccountID: custRes.Account.ID, Name: "unbounded"})
	if err != nil {
		t.Fatal(err)
	}
	if pU, _, err := f.svc.AuthenticatePAT(ctx, "customers", unboundedPAT); err != nil || pU.Ceiling != nil {
		t.Fatalf("unbounded PAT: %+v err=%v", pU, err)
	}
	scopedPAT, patCred, err := f.svc.IssuePAT(ctx, domainid.TokenSpec{
		RealmID: "customers", AccountID: custRes.Account.ID, Name: "readonly-pat", ScopeID: "scope_cust", Permissions: []string{"orders:items.read"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.svc.AuthenticatePAT(ctx, domainid.SystemRealmID, scopedPAT); !errors.Is(err, identity.ErrRealmMismatch) {
		t.Fatalf("cross-realm PAT: %v", err)
	}
	if pPAT, err := f.svc.AuthenticateAnyToken(ctx, scopedPAT); err != nil || pPAT.Ceiling == nil || pPAT.Ceiling.ScopeID != "scope_cust" || len(pPAT.Ceiling.Permissions) != 1 {
		t.Fatalf("scoped PAT principal: %+v err=%v", pPAT, err)
	}

	// TokenRing key rotation k1 -> k2 (accepts k1 while in PreviousSigningKeys, rejects once retired).
	cfgRot := fastTestAuthConfig(func() time.Time { return f.now })
	prevSecret := cfgRot.SigningSecret
	cfgRot.SigningKeyID, cfgRot.SigningSecret = "k2", []byte("rotated-signing-secret-fedcba9876543210fedcba9876")
	cfgRot.PreviousSigningKeys = map[string][]byte{"k1": prevSecret}
	svcRot, err := identity.NewAuthService(f.st, nil, cfgRot)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svcRot.AuthenticateSession(ctx, domainid.SystemRealmID, sysRes.Token); err != nil {
		t.Fatalf("rotated ring rejected k1 session: %v", err)
	}
	if _, _, err := svcRot.AuthenticatePAT(ctx, "customers", scopedPAT); err != nil {
		t.Fatalf("rotated ring rejected k1 PAT: %v", err)
	}
	cfgRot.PreviousSigningKeys = nil
	svcRet, err := identity.NewAuthService(f.st, nil, cfgRot)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svcRet.AuthenticateSession(ctx, domainid.SystemRealmID, sysRes.Token); !errors.Is(err, identity.ErrUnauthorized) {
		t.Fatalf("retired k1 session: %v", err)
	}

	if err := f.svc.RevokeCredential(ctx, "customers", patCred.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.svc.AuthenticatePAT(ctx, "customers", scopedPAT); !errors.Is(err, identity.ErrTokenExpired) {
		t.Fatalf("revoked PAT: %v", err)
	}
}

func TestBruteForceLockoutAndLoginEvents(t *testing.T) {
	f := newAuthFixture(t)
	ctx := f.ctx
	owner := f.bootstrapOwner("admin@fastdash.local", "AdminPass-2026!", "Admin")

	rm, _ := f.svc.Realms().Get(ctx, domainid.SystemRealmID)
	rm.AuthPolicy.PasswordPolicy.MaxFailedAttempts = 3
	rm.AuthPolicy.PasswordPolicy.LockDurationMinutes = 10
	if _, err := f.svc.Realms().UpdateRealm(ctx, rm); err != nil {
		t.Fatal(err)
	}

	for i := range 2 {
		f.now = f.now.Add(time.Second)
		if _, err := f.svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: owner.Email, Password: "wrong", IP: "10.0.0.1"}); !errors.Is(err, identity.ErrInvalidCredentials) {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
	}
	f.now = f.now.Add(time.Second)
	if _, err := f.svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: owner.Email, Password: "wrong", IP: "10.0.0.1"}); !errors.Is(err, identity.ErrAccountLocked) {
		t.Fatalf("attempt 3: %v", err)
	}
	f.now = f.now.Add(time.Second)
	if _, err := f.svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: owner.Email, Password: "AdminPass-2026!", IP: "10.0.0.1"}); !errors.Is(err, identity.ErrAccountLocked) {
		t.Fatalf("locked valid password: %v", err)
	}

	f.now = f.now.Add(11 * time.Minute)
	res, err := f.svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: owner.Email, Password: "AdminPass-2026!", IP: "10.0.0.2"})
	if err != nil {
		t.Fatalf("post-lockout login: %v", err)
	}
	if res.Account.AdminState != domainid.AccountAdminEnabled || res.Account.LastLoginIP != "10.0.0.2" || res.Account.LastLoginMethod != "password" || res.Account.LastLoginAt == nil {
		t.Fatalf("unexpected account state: %+v", res.Account)
	}

	// AuthenticateAnyTokenOnStore inside WithSnapshot (zero SQLite deadlock).
	if err := f.st.WithSnapshot(ctx, func(tx storage.Store) error {
		p, err := f.svc.AuthenticateAnyTokenOnStore(ctx, tx, res.Token)
		if err != nil {
			return err
		}
		if p.RealmID != domainid.SystemRealmID || p.AccountID != owner.ID {
			t.Fatalf("snapshot principal: %+v", p)
		}
		return nil
	}); err != nil {
		t.Fatalf("AuthenticateAnyTokenOnStore: %v", err)
	}

	evPage, err := f.st.PageLoginEvents(ctx, storage.LoginEventFilter{RealmID: domainid.SystemRealmID, AccountID: owner.ID})
	if err != nil || evPage.Total != 5 || evPage.Items[0].Result != domainaudit.LoginOutcomeSuccess || evPage.Items[1].FailureReason != "locked_account" {
		t.Fatalf("login events: total=%d items=%+v err=%v", evPage.Total, evPage.Items, err)
	}
}

func TestEncryptedTOTPTwoStepSetupReplayAndDisable(t *testing.T) {
	f := newAuthFixture(t)
	ctx := f.ctx
	owner := f.bootstrapOwner("admin@fastdash.local", "AdminPass-2026!", "Admin")

	var actions []string
	f.svc.Audit().AddSink(invitationAuditSink(func(ctx context.Context, ev domainaudit.Event) {
		if ev.Action != domainaudit.ActionTOTPEnable && ev.Action != domainaudit.ActionTOTPDisable { return }
		active, err := f.svc.HasActiveTOTP(ctx, ev.RealmID, ev.ActorID)
		if err != nil || ev.ActorID != owner.ID || ev.RealmID != domainid.SystemRealmID || ev.ScopeID == "" || active != (ev.Action == domainaudit.ActionTOTPEnable) {
			t.Errorf("MFA observer must see a committed change: %s active=%v err=%v", ev.Action, active, err)
		}
		actions = append(actions, ev.Action)
	}))
	setup, err := f.svc.SetupTOTP(ctx, domainid.SystemRealmID, owner.ID)
	if err != nil || setup.Secret == "" || !strings.HasPrefix(setup.OTPAuthURI, "otpauth://totp/") ||
		strings.ReplaceAll(setup.SecretGrouped, " ", "") != setup.Secret ||
		setup.Issuer != f.svc.TOTPIssuer() || setup.AccountLabel != owner.Email {
		t.Fatalf("SetupTOTP: %+v err=%v", setup, err)
	}
	if has, err := f.svc.HasActiveTOTP(ctx, domainid.SystemRealmID, owner.ID); err != nil || has {
		t.Fatalf("SetupTOTP must not activate before confirmation: has=%v err=%v", has, err)
	}

	validCode, err := totp.GenerateCode(setup.Secret, f.now)
	if err != nil {
		t.Fatal(err)
	}
	badCode := "999999"
	if badCode == validCode {
		badCode = "111111"
	}
	if _, err := f.svc.EnableTOTP(ctx, domainid.SystemRealmID, owner.ID, setup.Secret, badCode); !errors.Is(err, identity.ErrInvalidTOTP) {
		t.Fatalf("wrong EnableTOTP code: %v", err)
	}
	enableRes, err := f.svc.EnableTOTP(ctx, domainid.SystemRealmID, owner.ID, setup.Secret, validCode)
	if err != nil || !enableRes.Enabled || len(enableRes.RecoveryCodes) != 8 {
		t.Fatalf("EnableTOTP: %+v err=%v", enableRes, err)
	}
	seen := make(map[string]struct{}, 8)
	for _, rc := range enableRes.RecoveryCodes {
		if len(rc) != 9 || rc[4] != '-' {
			t.Fatalf("bad recovery format: %q", rc)
		}
		if _, dup := seen[rc]; dup {
			t.Fatalf("duplicate recovery code: %q", rc)
		}
		seen[rc] = struct{}{}
	}

	// Ciphertext & hashed recovery code verification (never plaintext).
	creds, err := f.st.ListCredentials(ctx, domainid.SystemRealmID, owner.ID, domainid.CredentialTypeTOTP)
	if err != nil || len(creds) != 1 || !strings.HasPrefix(creds[0].SecretHash, "enc:v1:") || strings.Contains(creds[0].SecretHash, setup.Secret) {
		t.Fatalf("TOTP stored insecurely: %+v err=%v", creds, err)
	}
	recCreds, err := f.st.ListCredentials(ctx, domainid.SystemRealmID, owner.ID, domainid.CredentialTypeTOTPRecovery)
	if err != nil || len(recCreds) != 8 {
		t.Fatalf("recovery creds: len=%d err=%v", len(recCreds), err)
	}
	for _, c := range recCreds {
		for _, plain := range enableRes.RecoveryCodes {
			if strings.Contains(c.SecretHash, plain) || c.Prefix != "" {
				t.Fatalf("recovery stored insecurely: %+v", c)
			}
		}
	}

	// Login enforcement + same-step replay rejection.
	login := func(code string) error {
		_, err := f.svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: owner.Email, Password: "AdminPass-2026!", TOTPCode: code})
		return err
	}
	if err := login(""); !errors.Is(err, identity.ErrTOTPRequired) {
		t.Fatalf("missing TOTP: %v", err)
	}
	if err := login(badCode); !errors.Is(err, identity.ErrInvalidTOTP) {
		t.Fatalf("bad TOTP: %v", err)
	}
	if err := login(validCode); err != nil {
		t.Fatalf("valid TOTP login: %v", err)
	}
	if err := login(validCode); !errors.Is(err, identity.ErrTOTPReplayed) {
		t.Fatalf("replay TOTP login: %v", err)
	}
	if ok, err := f.svc.VerifyAccountTOTP(ctx, domainid.SystemRealmID, owner.ID, validCode); ok || !errors.Is(err, identity.ErrTOTPReplayed) {
		t.Fatalf("replay VerifyAccountTOTP: ok=%v err=%v", ok, err)
	}

	// Next 30s step succeeds; one-time recovery code (lowercase no-hyphen) succeeds once then fails.
	f.now = f.now.Add(30 * time.Second)
	nextCode, _ := totp.GenerateCode(setup.Secret, f.now)
	if err := login(nextCode); err != nil {
		t.Fatalf("next step login: %v", err)
	}
	firstRec := enableRes.RecoveryCodes[0]
	if err := login(strings.ToLower(strings.ReplaceAll(firstRec, "-", ""))); err != nil {
		t.Fatalf("recovery login: %v", err)
	}
	if rem, err := f.svc.CountActiveRecoveryCodes(ctx, domainid.SystemRealmID, owner.ID); err != nil || rem != 7 {
		t.Fatalf("remaining recovery: %d err=%v", rem, err)
	}
	if err := login(firstRec); !errors.Is(err, identity.ErrInvalidTOTP) {
		t.Fatalf("reused recovery: %v", err)
	}

	// DisableTOTP blocked under MFAModeRequired, replay rejected under optional, fresh code disables & purges.
	rm, _ := f.svc.Realms().Get(ctx, domainid.SystemRealmID)
	rm.AuthPolicy.MFAMode = domainid.MFAModeRequired
	_, _ = f.svc.Realms().UpdateRealm(ctx, rm)
	if err := f.svc.DisableTOTP(ctx, domainid.SystemRealmID, owner.ID, nextCode); !errors.Is(err, identity.ErrMFARequired) {
		t.Fatalf("disable under required: %v", err)
	}
	rm.AuthPolicy.MFAMode = domainid.MFAModeOptional
	_, _ = f.svc.Realms().UpdateRealm(ctx, rm)
	if err := f.svc.DisableTOTP(ctx, domainid.SystemRealmID, owner.ID, badCode); !errors.Is(err, identity.ErrInvalidTOTP) {
		t.Fatalf("disable bad code: %v", err)
	}
	if err := f.svc.DisableTOTP(ctx, domainid.SystemRealmID, owner.ID, nextCode); !errors.Is(err, identity.ErrTOTPReplayed) {
		t.Fatalf("disable replay code: %v", err)
	}
	f.now = f.now.Add(30 * time.Second)
	disableCode, _ := totp.GenerateCode(setup.Secret, f.now)
	if err := f.svc.DisableTOTP(ctx, domainid.SystemRealmID, owner.ID, disableCode); err != nil {
		t.Fatalf("DisableTOTP: %v", err)
	}
	if has, _ := f.svc.HasActiveTOTP(ctx, domainid.SystemRealmID, owner.ID); has {
		t.Fatal("TOTP still active")
	}
	if rem, _ := f.svc.CountActiveRecoveryCodes(ctx, domainid.SystemRealmID, owner.ID); rem != 0 {
		t.Fatalf("remaining recovery codes after disable: %d", rem)
	}
	if strings.Join(actions, ",") != domainaudit.ActionTOTPEnable+","+domainaudit.ActionTOTPDisable {
		t.Fatalf("MFA success exactly once and failures never: %v", actions)
	}
}

func TestRecoveryCodeConcurrencyAdminResetMFAAndUsernameOnly(t *testing.T) {
	f := newAuthFixture(t, func(cfg *identity.AuthConfig) { cfg.LoginRateLimit = -1 })
	ctx := f.ctx
	owner := f.bootstrapOwner("admin@fastdash.local", "AdminPass-2026!", "System Admin")

	rm, _ := f.svc.Realms().Get(ctx, domainid.SystemRealmID)
	rm.AuthPolicy.MFAMode = domainid.MFAModeRequired
	rm.AuthPolicy.PasswordPolicy.MaxFailedAttempts = 20
	_, _ = f.svc.Realms().UpdateRealm(ctx, rm)

	setup, err := f.svc.SetupTOTP(ctx, domainid.SystemRealmID, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totp.GenerateCode(setup.Secret, f.now)
	enRes, err := f.svc.EnableTOTP(ctx, domainid.SystemRealmID, owner.ID, setup.Secret, code)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	var successes atomic.Int32
	for range 6 {
		wg.Go(func() {
			_, e := f.svc.Login(ctx, domainid.LoginInput{
				RealmID: domainid.SystemRealmID, Identifier: owner.Email, Password: "AdminPass-2026!", TOTPCode: enRes.RecoveryCodes[0], IP: "198.51.100.30",
			})
			if e == nil {
				successes.Add(1)
			} else if !errors.Is(e, identity.ErrInvalidTOTP) {
				t.Errorf("unexpected concurrent recovery error: %v", e)
			}
		})
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatalf("recovery redemptions = %d, want 1", successes.Load())
	}
	if rem, err := f.svc.CountActiveRecoveryCodes(ctx, domainid.SystemRealmID, owner.ID); err != nil || rem != 7 {
		t.Fatalf("remaining recovery = %d err=%v", rem, err)
	}

	// AdminResetAccountMFA clears TOTP + recovery codes even under MFAModeRequired and audits it.
	if err := f.svc.AdminResetAccountMFA(ctx, domainid.SystemRealmID, owner.ID, owner.ID); err != nil {
		t.Fatal(err)
	}
	if has, _ := f.svc.HasActiveTOTP(ctx, domainid.SystemRealmID, owner.ID); has {
		t.Fatal("TOTP still active after AdminResetAccountMFA")
	}
	if rem, _ := f.svc.CountActiveRecoveryCodes(ctx, domainid.SystemRealmID, owner.ID); rem != 0 {
		t.Fatalf("recovery codes remaining: %d", rem)
	}
	if _, err := f.svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: owner.Email, Password: "AdminPass-2026!", IP: "198.51.100.31"}); err != nil {
		t.Fatalf("login after AdminResetAccountMFA: %v", err)
	}
	if audPage, err := f.st.PageAudits(ctx, storage.AuditEventFilter{RealmID: domainid.SystemRealmID, Action: domainaudit.ActionTOTPAdminReset}); err != nil || audPage.Total != 1 {
		t.Fatalf("admin_reset audit: total=%d err=%v", audPage.Total, err)
	}

	// Username-only account (empty email) supports TOTP + recovery redemption.
	pwHash, _ := f.svc.Hasher().Hash("UserOnlyPass-2026!")
	if err := f.st.CreateAccount(ctx, domainid.Account{
		ID: "acc_user_only", RealmID: domainid.SystemRealmID, Kind: domainid.AccountKindHuman,
		Username: "ops_user", DisplayName: "Ops User", AdminState: domainid.AccountAdminEnabled, CreatedAt: f.now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.CreateCredential(ctx, domainid.Credential{
		ID: "cred_pw_user_only", RealmID: domainid.SystemRealmID, AccountID: "acc_user_only",
		Type: domainid.CredentialTypePassword, Name: "password", SecretHash: pwHash, CreatedAt: f.now,
	}); err != nil {
		t.Fatal(err)
	}
	uSetup, err := f.svc.SetupTOTP(ctx, domainid.SystemRealmID, "acc_user_only")
	if err != nil || uSetup.AccountLabel != "ops_user" {
		t.Fatalf("SetupTOTP username-only: %+v err=%v", uSetup, err)
	}
	uCode, _ := totp.GenerateCode(uSetup.Secret, f.now)
	uEnable, err := f.svc.EnableTOTP(ctx, domainid.SystemRealmID, "acc_user_only", uSetup.Secret, uCode)
	if err != nil || len(uEnable.RecoveryCodes) != 8 {
		t.Fatalf("EnableTOTP username-only: %+v err=%v", uEnable, err)
	}
	if _, err := f.svc.Login(ctx, domainid.LoginInput{
		RealmID: domainid.SystemRealmID, Identifier: "ops_user", Password: "UserOnlyPass-2026!", TOTPCode: uEnable.RecoveryCodes[0], IP: "198.51.100.32",
	}); err != nil {
		t.Fatalf("username-only recovery login: %v", err)
	}
	if rem, err := f.svc.CountActiveRecoveryCodes(ctx, domainid.SystemRealmID, "acc_user_only"); err != nil || rem != 7 {
		t.Fatalf("username-only remaining recovery: %d err=%v", rem, err)
	}
}

func TestSelfRegisterAtomicityPasswordResetAndChangePassword(t *testing.T) {
	f := newAuthFixture(t)
	ctx := f.ctx
	f.ensureSystemRealm()
	f.createRealm("app", "scope_app", []string{"app:data.read"}, true, "role_member")
	if err := f.st.UpsertRole(ctx, authz.PolicyRole{
		ID: "role_member", RealmID: "app", ScopeID: "scope_app", Name: "Member", Rules: map[string]authz.Effect{"app:data.read": authz.EffectAllow},
	}); err != nil {
		t.Fatal(err)
	}

	var in identity.SelfRegisterInput
	if err := json.Unmarshal([]byte(`{"email":"eve@example.com","username":"eve_user","display_name":"Eve","password":"SafePassword-2026!","attributes":{"tier":"vip","role":"admin"}}`), &in); err != nil {
		t.Fatal(err)
	}
	res, err := f.svc.SelfRegister(ctx, "app", in, domain.RequestMeta{IP: "198.51.100.7", HTTPS: true})
	if err != nil || len(res.Account.Attributes) != 0 {
		t.Fatalf("SelfRegister / attribute leak: attrs=%+v err=%v", res.Account.Attributes, err)
	}
	if bindings, err := f.st.ListBindingsByScopes(ctx, "app", []string{"scope_app"}); err != nil || len(bindings) != 1 || bindings[0].RoleID != "role_member" {
		t.Fatalf("default role binding: %+v err=%v", bindings, err)
	}

	// Missing default role rolls back with zero orphan account.
	rm, _ := f.svc.Realms().Get(ctx, "app")
	rm.AuthPolicy.DefaultRoleIDs = []string{"role_member", "role_nonexistent"}
	_, _ = f.svc.Realms().UpdateRealm(ctx, rm)
	if _, err := f.svc.SelfRegister(ctx, "app", identity.SelfRegisterInput{Email: "orphan@example.com", Password: "SafePassword-2026!"}, domain.RequestMeta{}); err == nil {
		t.Fatal("expected missing default role to fail")
	}
	if _, err := f.st.GetAccountByEmail(ctx, "app", "orphan@example.com"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("orphan account persisted: %v", err)
	}

	// Single-consumption concurrent password reset revokes prior session.
	resetToken, _, err := f.svc.CreatePasswordReset(ctx, "app", res.Account.ID)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var successes atomic.Int32
	for range 6 {
		wg.Go(func() {
			if e := f.svc.RedeemPasswordReset(ctx, "app", resetToken, "NewResetPass-2026!"); e == nil {
				successes.Add(1)
			} else if !errors.Is(e, identity.ErrTokenExpired) {
				t.Errorf("unexpected reset error: %v", e)
			}
		})
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatalf("reset redemptions = %d, want 1", successes.Load())
	}
	if _, _, err := f.svc.AuthenticateSession(ctx, "app", res.Token); !errors.Is(err, identity.ErrSessionExpired) {
		t.Fatalf("session after reset: %v", err)
	}

	relogin, err := f.svc.Login(ctx, domainid.LoginInput{RealmID: "app", Identifier: "eve@example.com", Password: "NewResetPass-2026!"})
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := f.svc.AuthenticateSession(ctx, "app", relogin.Token)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.ChangePassword(ctx, p, "NewResetPass-2026!", "ChangedPass-2026!"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.svc.AuthenticateSession(ctx, "app", relogin.Token); !errors.Is(err, identity.ErrSessionExpired) {
		t.Fatalf("session after ChangePassword: %v", err)
	}
}

func TestRateLimitIdleTimeoutLogoutServiceKeyAndSessionLifecycle(t *testing.T) {
	f := newAuthFixture(t, func(cfg *identity.AuthConfig) {
		cfg.LoginRateLimit = 2
		cfg.LoginRateWindow = time.Minute
		cfg.EncryptionKeyID = "ek1"
		cfg.EncryptionKey = bytes.Repeat([]byte{0xa1}, 32)
		cfg.PreviousEncryptionKeys = map[string][]byte{"ek0": bytes.Repeat([]byte{0xb2}, 32)}
	})
	ctx := f.ctx
	f.svc.SetOAuthClient(oauth2.NewClient())
	if f.svc.Audit() == nil || f.svc.SecretBox() == nil || f.svc.TokenRing() == nil || f.svc.Hasher() == nil || f.svc.Ephemeral() == nil {
		t.Fatal("nil service accessors")
	}
	owner := f.bootstrapOwner("admin@fastdash.local", "AdminPass-2026!", "Admin")

	// Rate limit triggers on 3rd attempt.
	for range 2 {
		_, _ = f.svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: "nobody@fastdash.local", Password: "bad", IP: "10.9.9.9"})
	}
	if _, err := f.svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: "nobody@fastdash.local", Password: "bad", IP: "10.9.9.9"}); !errors.Is(err, identity.ErrRateLimited) {
		t.Fatalf("rate limit: %v", err)
	}

	rm, _ := f.svc.Realms().Get(ctx, domainid.SystemRealmID)
	rm.SessionPolicy.IdleTimeoutSeconds = 300
	rm.AuthPolicy.PasswordPolicy.MaxFailedAttempts = 1
	_, _ = f.svc.Realms().UpdateRealm(ctx, rm)

	if _, err := f.svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: owner.Email, Password: "wrong", IP: "10.9.9.8"}); !errors.Is(err, identity.ErrAccountLocked) {
		t.Fatalf("lockout: %v", err)
	}
	if unlocked, err := f.svc.UnlockAccount(ctx, domainid.SystemRealmID, owner.ID); err != nil || unlocked.AdminState != domainid.AccountAdminEnabled || unlocked.LockedUntil != nil {
		t.Fatalf("UnlockAccount: %+v err=%v", unlocked, err)
	}

	// Cookie auth + Logout + Idle timeout.
	res, err := f.svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: owner.Email, Password: "AdminPass-2026!", IP: "10.9.9.7", HTTPS: true})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(res.Cookie)
	allowed := domainid.NewRealmSet(domainid.SystemRealmID)
	if p, present, err := f.svc.AuthenticateAllowedRealms(req, allowed); !present || err != nil || p.AccountID != owner.ID || p.SessionID == "" {
		t.Fatalf("cookie auth: present=%v account=%q err=%v", present, p.AccountID, err)
	}
	if clearCookie, err := f.svc.Logout(ctx, domainid.SystemRealmID, res.Token, true); err != nil || clearCookie.MaxAge != -1 || !clearCookie.Secure {
		t.Fatalf("Logout cookie: %+v err=%v", clearCookie, err)
	}
	if _, _, err := f.svc.AuthenticateSession(ctx, domainid.SystemRealmID, res.Token); !errors.Is(err, identity.ErrSessionExpired) {
		t.Fatalf("session after logout: %v", err)
	}

	res2, err := f.svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: owner.Email, Password: "AdminPass-2026!", IP: "10.9.9.6"})
	if err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(6 * time.Minute)
	if _, _, err := f.svc.AuthenticateSession(ctx, domainid.SystemRealmID, res2.Token); !errors.Is(err, identity.ErrSessionExpired) {
		t.Fatalf("idle timeout: %v", err)
	}

	// ServiceKey + X-API-Key + anonymous request + SetPassword.
	svcKey, _, err := f.svc.IssueServiceKey(ctx, domainid.TokenSpec{
		RealmID: domainid.SystemRealmID, AccountID: owner.ID, Name: "ci-bot",
		ScopeID: authz.RootScopeID, Permissions: []string{"audit:logs.read"}, TTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if pSvc, err := f.svc.AuthenticateAnyToken(ctx, svcKey); err != nil || pSvc.Ceiling == nil || pSvc.Ceiling.Permissions[0] != "audit:logs.read" {
		t.Fatalf("service key: %+v err=%v", pSvc, err)
	}
	apiReq := httptest.NewRequest(http.MethodGet, "/", nil)
	apiReq.Header.Set("X-API-Key", svcKey)
	if p, present, err := f.svc.AuthenticateAllowedRealms(apiReq, allowed); !present || err != nil || p.AccountID != owner.ID || p.SessionID != "" {
		t.Fatalf("X-API-Key auth: present=%v account=%q err=%v", present, p.AccountID, err)
	}
	if _, present, err := f.svc.AuthenticateAllowedRealms(httptest.NewRequest(http.MethodGet, "/", nil), allowed); present || err != nil {
		t.Fatalf("anonymous request: present=%v err=%v", present, err)
	}
	if err := f.svc.SetPassword(ctx, domainid.SystemRealmID, owner.ID, "AdminReset-2026!"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Login(ctx, domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: owner.Email, Password: "AdminReset-2026!", IP: "10.9.9.5"}); err != nil {
		t.Fatalf("login after SetPassword: %v", err)
	}

	// Username login, single/all session revocation, VerifyAccountTOTP, expired & disabled account blocks.
	f.createRealm("app", "scope_app", []string{"app:data.read"}, true)
	reg, err := f.svc.SelfRegister(ctx, "app", identity.SelfRegisterInput{
		Email: "user1@example.com", Username: "user_one", DisplayName: "User One", Password: "UserPass-2026!",
	}, domain.RequestMeta{IP: "10.0.0.10", HTTPS: true})
	if err != nil {
		t.Fatal(err)
	}
	login1, err := f.svc.Login(ctx, domainid.LoginInput{RealmID: "app", Identifier: "user_one", Password: "UserPass-2026!", IP: "10.0.0.11"})
	if err != nil || login1.Account.ID != reg.Account.ID {
		t.Fatalf("username login: %+v err=%v", login1, err)
	}
	if err := f.svc.RevokeSession(ctx, "app", login1.Session.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.svc.AuthenticateSession(ctx, "app", login1.Token); !errors.Is(err, identity.ErrSessionExpired) {
		t.Fatalf("revoked session: %v", err)
	}
	if _, _, err := f.svc.AuthenticateSession(ctx, "app", reg.Token); err != nil {
		t.Fatalf("sibling session affected: %v", err)
	}
	if err := f.svc.RevokeAllSessions(ctx, "app", reg.Account.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.svc.AuthenticateSession(ctx, "app", reg.Token); !errors.Is(err, identity.ErrSessionExpired) {
		t.Fatalf("RevokeAllSessions: %v", err)
	}

	setup, _ := f.svc.SetupTOTP(ctx, "app", reg.Account.ID)
	code, _ := totp.GenerateCode(setup.Secret, f.now)
	if _, err := f.svc.EnableTOTP(ctx, "app", reg.Account.ID, setup.Secret, code); err != nil {
		t.Fatal(err)
	}
	if ok, err := f.svc.VerifyAccountTOTP(ctx, "app", reg.Account.ID, code); err != nil || !ok {
		t.Fatalf("VerifyAccountTOTP: ok=%v err=%v", ok, err)
	}
	if ok2, err2 := f.svc.VerifyAccountTOTP(ctx, "app", reg.Account.ID, code); ok2 || !errors.Is(err2, identity.ErrTOTPReplayed) {
		t.Fatalf("VerifyAccountTOTP replay: ok=%v err=%v", ok2, err2)
	}

	past := f.now.Add(-time.Minute)
	acc, _ := f.st.GetAccount(ctx, "app", reg.Account.ID)
	acc.ExpiresAt = &past
	_ = f.st.UpdateAccount(ctx, acc)
	if _, err := f.svc.Login(ctx, domainid.LoginInput{RealmID: "app", Identifier: "user1@example.com", Password: "UserPass-2026!", TOTPCode: code}); !errors.Is(err, identity.ErrAccountExpired) {
		t.Fatalf("expired account: %v", err)
	}
	acc.ExpiresAt = nil
	acc.AdminState = domainid.AccountAdminDisabled
	_ = f.st.UpdateAccount(ctx, acc)
	if _, err := f.svc.Login(ctx, domainid.LoginInput{RealmID: "app", Identifier: "user1@example.com", Password: "UserPass-2026!", TOTPCode: code}); !errors.Is(err, identity.ErrAccountInactive) {
		t.Fatalf("disabled account: %v", err)
	}
}

func TestConfigValidationDisabledRealmAndTokenErrorGuards(t *testing.T) {
	if _, err := identity.NewAuthService(nil, nil, testAuthConfig()); err == nil {
		t.Fatal("expected nil store error")
	}
	badShort := testAuthConfig()
	badShort.SigningSecret = []byte("short")
	if _, err := identity.NewTokenRing(badShort); err == nil {
		t.Fatal("expected short signing secret error")
	}
	if _, err := identity.NewSecretBox(badShort); err == nil {
		t.Fatal("expected short secretbox derivation error")
	}
	for _, mutate := range []func(*identity.AuthConfig){
		func(c *identity.AuthConfig) { c.EncryptionKey = []byte("too-short") },
		func(c *identity.AuthConfig) {
			c.PreviousEncryptionKeys = map[string][]byte{"ek1": bytes.Repeat([]byte{0xbb}, 32)}
		},
		func(c *identity.AuthConfig) { c.PreviousEncryptionKeys = map[string][]byte{"ek0": []byte("short")} },
	} {
		c := testAuthConfig()
		c.RequireEncryptionKey, c.EncryptionKeyID, c.EncryptionKey = true, "ek1", bytes.Repeat([]byte{0xaa}, 32)
		mutate(&c)
		if _, err := identity.NewSecretBox(c); err == nil {
			t.Fatalf("expected NewSecretBox error for config %+v", c)
		}
	}

	f := newAuthFixture(t)
	ctx := f.ctx
	f.bootstrapOwner("admin@fastdash.local", "AdminPass-2026!", "Admin")

	_ = f.st.CreateScopeNode(ctx, authz.ScopeNode{
		ID: "scope_dis", ParentID: authz.RootScopeID, Path: "/root/scope_dis", Depth: 1, Kind: "org", Slug: "dis", Name: "Disabled",
	})
	disabled := false
	rmDis, err := f.svc.Realms().CreateRealm(ctx, domainid.RealmSpec{
		ID: "disabled_rm", Name: "Disabled", Enabled: &disabled, RootScopeID: "scope_dis", Boundary: []string{"dis:items.read"},
		SessionPolicy: &domainid.SessionPolicy{TTLSeconds: 0, CookiePath: "custom"},
	})
	if err != nil || rmDis.SessionPolicy.CookiePath != "/custom" || rmDis.SessionPolicy.TTLSeconds != 86400 {
		t.Fatalf("disabled realm normalization: %+v err=%v", rmDis, err)
	}

	disabledChecks := []struct {
		name string
		err  error
	}{
		{"Login", func() error {
			_, e := f.svc.Login(ctx, domainid.LoginInput{RealmID: "disabled_rm", Identifier: "a@b.c", Password: "p"})
			return e
		}()},
		{"SelfRegister", func() error {
			_, e := f.svc.SelfRegister(ctx, "disabled_rm", identity.SelfRegisterInput{Email: "a@b.c", Password: "Password123!"}, domain.RequestMeta{})
			return e
		}()},
		{"SetupTOTP", func() error { _, e := f.svc.SetupTOTP(ctx, "disabled_rm", "acc_1"); return e }()},
		{"EnableTOTP", func() error {
			_, e := f.svc.EnableTOTP(ctx, "disabled_rm", "acc_1", "JBSWY3DPEHPK3PXP", "123456")
			return e
		}()},
		{"DisableTOTP", f.svc.DisableTOTP(ctx, "disabled_rm", "acc_1", "123456")},
		{"AdminResetMFA", f.svc.AdminResetAccountMFA(ctx, "disabled_rm", "acc_1", "actor_1")},
		{"IssuePAT", func() error {
			_, _, e := f.svc.IssuePAT(ctx, domainid.TokenSpec{RealmID: "disabled_rm", AccountID: "acc_1", Name: "p"})
			return e
		}()},
		{"CreateReset", func() error { _, _, e := f.svc.CreatePasswordReset(ctx, "disabled_rm", "acc_1"); return e }()},
		{"RedeemReset", f.svc.RedeemPasswordReset(ctx, "disabled_rm", "tok", "Password123!")},
		{"StartOAuth", func() error { _, _, e := f.svc.StartOAuth(ctx, "disabled_rm", "gh", "https://app.test/cb"); return e }()},
		{"OAuthCallback", func() error { _, e := f.svc.HandleOAuthCallback(ctx, "disabled_rm", "gh", "c", "s", ""); return e }()},
		{"ExchangeOAuth", func() error { _, _, e := f.svc.ExchangeOAuthCode(ctx, "disabled_rm", "c", "", "", false); return e }()},
		{"VerifyOAuthMFA", func() error {
			_, _, e := f.svc.VerifyOAuthMFAChallenge(ctx, "disabled_rm", "c", "123456", "", "", false)
			return e
		}()},
		{"CreateClient", func() error {
			_, _, e := f.svc.Clients().CreateClient(ctx, domainid.ClientSpec{RealmID: "disabled_rm", Name: "x", Kind: domainid.ClientKindM2M})
			return e
		}()},
	}
	for _, tc := range disabledChecks {
		if !errors.Is(tc.err, identity.ErrRealmDisabled) {
			t.Errorf("%s: got %v, want ErrRealmDisabled", tc.name, tc.err)
		}
	}
	for _, bad := range []string{"", "unknown_prefix.k1.abc", "iam_sess_bad!realm.k1.abc", "iam_pat_bad!realm.k1.abc", "iam_svc_bad!realm.k1.abc"} {
		if _, err := f.svc.AuthenticateAnyToken(ctx, bad); !errors.Is(err, identity.ErrUnauthorized) {
			t.Errorf("AuthenticateAnyToken(%q) = %v", bad, err)
		}
	}
	if _, _, err := f.svc.AuthenticateSession(ctx, "", ""); !errors.Is(err, identity.ErrUnauthorized) {
		t.Fatalf("empty AuthenticateSession: %v", err)
	}
	if _, _, err := f.svc.AuthenticatePAT(ctx, "", ""); !errors.Is(err, identity.ErrUnauthorized) {
		t.Fatalf("empty AuthenticatePAT: %v", err)
	}
	if err := f.svc.RevokeSession(ctx, domainid.SystemRealmID, "sess_missing"); !errors.Is(err, identity.ErrSessionExpired) {
		t.Fatalf("missing RevokeSession: %v", err)
	}
	if err := f.svc.RevokeCredential(ctx, domainid.SystemRealmID, "cred_missing"); !errors.Is(err, identity.ErrTokenExpired) {
		t.Fatalf("missing RevokeCredential: %v", err)
	}
}
