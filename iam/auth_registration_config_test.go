package iam_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	identity "github.com/fastabc/fastiam/iam"
)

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
