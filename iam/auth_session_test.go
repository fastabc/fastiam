package iam_test

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/fastabc/fastiam/authkit/oauth2"
	"github.com/fastabc/fastiam/authkit/totp"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	identity "github.com/fastabc/fastiam/iam"
	storage "github.com/fastabc/fastiam/store"
)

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

func TestRateLimitIdleTimeoutLogoutServiceKeyAndSessionLifecycle(t *testing.T) {
	f := newAuthFixture(t, func(cfg *identity.AuthConfig) {
		cfg.LoginRateLimit = 2
		cfg.LoginRateWindow = time.Minute
		cfg.EncryptionKeyID = "ek1"
		cfg.EncryptionKey = bytes.Repeat([]byte{0xa1}, 32)
		cfg.PreviousEncryptionKeys = map[string][]byte{"ek0": bytes.Repeat([]byte{0xb2}, 32)}
		cfg.OAuthClient = oauth2.NewClient()
	})
	ctx := f.ctx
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
	if ok, err := f.svc.VerifyAccountTOTP(ctx, "app", reg.Account.ID, code); ok || !errors.Is(err, identity.ErrTOTPReplayed) {
		t.Fatalf("VerifyAccountTOTP enrollment replay: ok=%v err=%v", ok, err)
	}
	f.now = f.now.Add(30 * time.Second)
	code, _ = totp.GenerateCode(setup.Secret, f.now)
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

func TestIssueServiceKeyAdminActorAndPrincipalUsername(t *testing.T) {
	f := newAuthFixture(t)
	ctx := f.ctx
	f.bootstrapOwner("owner@example.test", "StrongPass-2026!", "Owner")
	svcAcc := domainid.Account{
		ID: "svc_bot", RealmID: domainid.SystemRealmID, Kind: domainid.AccountKindService,
		Username: "deploy-bot", Email: "bot@example.test", DisplayName: "Deploy Bot",
		AdminState: domainid.AccountAdminEnabled, CreatedAt: f.now, UpdatedAt: f.now,
	}
	if err := f.st.CreateAccount(ctx, svcAcc); err != nil {
		t.Fatal(err)
	}
	adminCtx := domainid.WithPrincipal(ctx, domainid.Principal{
		RealmID: domainid.SystemRealmID, AccountID: "admin_actor", DisplayName: "Ops Admin",
	})
	rawKey, _, err := f.svc.IssueServiceKey(adminCtx, domainid.TokenSpec{
		RealmID: domainid.SystemRealmID, AccountID: svcAcc.ID, Name: "ci-key",
		ScopeID: authz.RootScopeID, Permissions: []string{"app:job.run"}, TTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Verify audit actor attribution records the admin caller, not the target service account.
	page, err := f.st.PageAudits(ctx, storage.AuditEventFilter{RealmID: domainid.SystemRealmID, Action: "iam.token.issue", Limit: 10})
	if err != nil || len(page.Items) == 0 {
		t.Fatalf("PageAudits: len=%d err=%v", len(page.Items), err)
	}
	if ev := page.Items[0]; ev.ActorID != "admin_actor" || ev.ActorName != "Ops Admin" {
		t.Fatalf("IssueServiceKey audit actor=(%q,%q), want (admin_actor, Ops Admin)", ev.ActorID, ev.ActorName)
	}
	// Verify Principal.Username is populated on token auth and deferred re-verification.
	p, err := f.svc.AuthenticateAnyToken(ctx, rawKey)
	if err != nil {
		t.Fatalf("AuthenticateAnyToken: %v", err)
	}
	if p.Username != "deploy-bot" {
		t.Fatalf("token Principal.Username = %q, want deploy-bot", p.Username)
	}
	dp, err := f.svc.VerifyDeferredCredentialOnStore(ctx, f.st, p, "")
	if err != nil {
		t.Fatalf("VerifyDeferredCredentialOnStore: %v", err)
	}
	if dp.Username != "deploy-bot" {
		t.Fatalf("deferred Principal.Username = %q, want deploy-bot", dp.Username)
	}
}
