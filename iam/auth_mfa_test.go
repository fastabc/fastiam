package iam_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastiam/authkit/totp"
	"github.com/fastabc/fastiam/coord"

	domainaudit "github.com/fastabc/fastiam/domain/audit"
	domainid "github.com/fastabc/fastiam/domain/identity"
	identity "github.com/fastabc/fastiam/iam"
	storage "github.com/fastabc/fastiam/store"
)

func TestEncryptedTOTPTwoStepSetupReplayAndDisable(t *testing.T) {
	f := newAuthFixture(t)
	ctx := f.ctx
	owner := f.bootstrapOwner("admin@fastdash.local", "AdminPass-2026!", "Admin")

	var actions []string
	f.svc.Audit().AddSink(invitationAuditSink(func(ctx context.Context, ev domainaudit.Event) {
		if ev.Action != domainaudit.ActionTOTPEnable && ev.Action != domainaudit.ActionTOTPDisable {
			return
		}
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
	// Enrollment code is already consumed in the replay limiter (F15).
	if err := login(validCode); !errors.Is(err, identity.ErrTOTPReplayed) {
		t.Fatalf("enrollment code replay TOTP login: %v", err)
	}
	f.now = f.now.Add(30 * time.Second)
	validCode, _ = totp.GenerateCode(setup.Secret, f.now)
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

func TestDisableTOTPGuardsAndRecoveryCode(t *testing.T) {
	f := newAuthFixture(t, func(cfg *identity.AuthConfig) { cfg.LoginRateLimit = 3 })
	ctx := f.ctx
	owner := f.bootstrapOwner("mfa@example.test", "StrongPass-2026!", "Owner")

	setup, err := f.svc.SetupTOTP(ctx, domainid.SystemRealmID, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totp.GenerateCode(setup.Secret, f.now)
	enRes, err := f.svc.EnableTOTP(ctx, domainid.SystemRealmID, owner.ID, setup.Secret, code)
	if err != nil {
		t.Fatal(err)
	}
	// Disabled account must be rejected.
	acc, _ := f.st.GetAccount(ctx, domainid.SystemRealmID, owner.ID)
	acc.AdminState = domainid.AccountAdminDisabled
	_ = f.st.UpdateAccount(ctx, acc)
	if err := f.svc.DisableTOTP(ctx, domainid.SystemRealmID, owner.ID, enRes.RecoveryCodes[0]); !errors.Is(err, identity.ErrAccountInactive) {
		t.Fatalf("disabled DisableTOTP = %v, want ErrAccountInactive", err)
	}
	// Re-enable and verify recovery code succeeds and disables TOTP.
	acc.AdminState = domainid.AccountAdminEnabled
	_ = f.st.UpdateAccount(ctx, acc)
	if err := f.svc.DisableTOTP(ctx, domainid.SystemRealmID, owner.ID, enRes.RecoveryCodes[0]); err != nil {
		t.Fatalf("DisableTOTP with recovery code failed: %v", err)
	}
	if active, err := f.svc.HasActiveTOTP(ctx, domainid.SystemRealmID, owner.ID); err != nil || active {
		t.Fatalf("expected TOTP disabled after recovery code, active=%v err=%v", active, err)
	}
	// Rate limit enforced on repeated bad DisableTOTP calls.
	f.now = f.now.Add(30 * time.Second)
	code2, _ := totp.GenerateCode(setup.Secret, f.now)
	if _, err := f.svc.EnableTOTP(ctx, domainid.SystemRealmID, owner.ID, setup.Secret, code2); err != nil {
		t.Fatal(err)
	}
	var rateLimited bool
	for range 5 {
		if err := f.svc.DisableTOTP(ctx, domainid.SystemRealmID, owner.ID, "000000"); errors.Is(err, identity.ErrRateLimited) {
			rateLimited = true
			break
		}
	}
	if !rateLimited {
		t.Fatal("expected DisableTOTP rate limit error after repeated attempts")
	}
}

func TestTOTPEnrollmentRequiresReplayReservation(t *testing.T) {
	limiter := coord.NewMemory(64)
	f := newAuthFixture(t, func(cfg *identity.AuthConfig) { cfg.Limiter = limiter })
	owner := f.bootstrapOwner("mfa@example.test", "StrongPass-2026!", "Owner")
	setup, err := f.svc.SetupTOTP(f.ctx, domainid.SystemRealmID, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(setup.Secret, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := limiter.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.EnableTOTP(f.ctx, domainid.SystemRealmID, owner.ID, setup.Secret, code); !errors.Is(err, coord.ErrClosed) {
		t.Fatalf("enrollment with unavailable coordinator: %v", err)
	}
	if active, err := f.svc.HasActiveTOTP(f.ctx, domainid.SystemRealmID, owner.ID); err != nil || active {
		t.Fatalf("active after failed enrollment = %t, err = %v", active, err)
	}
	if count, err := f.svc.CountActiveRecoveryCodes(f.ctx, domainid.SystemRealmID, owner.ID); err != nil || count != 0 {
		t.Fatalf("recovery codes after failed enrollment = %d, err = %v", count, err)
	}
}

type policyChangeLimiter struct {
	coord.Limiter
	beforeReplay func()
}

func (l *policyChangeLimiter) Take(ctx context.Context, key string, limit int, window time.Duration) (bool, time.Duration, error) {
	if l.beforeReplay != nil && strings.HasPrefix(key, "totp_step:") {
		f := l.beforeReplay
		l.beforeReplay = nil
		f()
	}
	return l.Limiter.Take(ctx, key, limit, window)
}

// A realm policy update completed during verification must govern the credential write.
func TestTOTPEnrollmentAndRemovalUseCurrentRealmPolicy(t *testing.T) {
	mem := coord.NewMemory(64)
	defer mem.Close()
	l := &policyChangeLimiter{Limiter: mem}
	f := newAuthFixture(t, func(cfg *identity.AuthConfig) { cfg.Limiter = l })
	acc := f.bootstrapOwner("owner@example.com", "AdminPass-2026!", "owner")
	realm := domainid.SystemRealmID
	setMode := func(mode domainid.MFAMode) {
		t.Helper()
		rm, err := f.svc.Realms().Get(f.ctx, realm)
		if err != nil {
			t.Fatal(err)
		}
		rm.AuthPolicy.MFAMode = mode
		if _, err := f.svc.Realms().UpdateRealm(f.ctx, rm); err != nil {
			t.Fatal(err)
		}
	}
	setup, err := f.svc.SetupTOTP(f.ctx, realm, acc.ID)
	if err != nil {
		t.Fatal(err)
	}
	nextCode := func() string {
		t.Helper()
		f.now = f.now.Add(30 * time.Second)
		code, err := totp.GenerateCode(setup.Secret, f.now)
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	l.beforeReplay = func() { setMode(domainid.MFAModeOff) }
	if _, err := f.svc.EnableTOTP(f.ctx, realm, acc.ID, setup.Secret, nextCode()); !errors.Is(err, identity.ErrMFADisabled) {
		t.Fatalf("enroll under updated off policy: %v", err)
	}
	setMode(domainid.MFAModeOptional)
	if _, err := f.svc.EnableTOTP(f.ctx, realm, acc.ID, setup.Secret, nextCode()); err != nil {
		t.Fatal(err)
	}
	l.beforeReplay = func() { setMode(domainid.MFAModeRequired) }
	if err := f.svc.DisableTOTP(f.ctx, realm, acc.ID, nextCode()); !errors.Is(err, identity.ErrMFARequired) {
		t.Fatalf("remove under updated required policy: %v", err)
	}
	if has, err := f.svc.HasActiveTOTP(f.ctx, realm, acc.ID); err != nil || !has {
		t.Fatalf("active = %v after rejected removal, err = %v", has, err)
	}
}

func TestDisableTOTPPropagatesAccountLock(t *testing.T) {
	f := newAuthFixture(t)
	rmID := domainid.SystemRealmID
	acc := f.bootstrapOwner("owner@example.com", "AdminPass-2026!", "owner")
	rm, err := f.svc.Realms().Get(f.ctx, rmID)
	if err != nil {
		t.Fatal(err)
	}
	rm.AuthPolicy.PasswordPolicy.MaxFailedAttempts = 1
	if _, err := f.svc.Realms().UpdateRealm(f.ctx, rm); err != nil {
		t.Fatal(err)
	}
	setup, err := f.svc.SetupTOTP(f.ctx, rmID, acc.ID)
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(setup.Secret, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.EnableTOTP(f.ctx, rmID, acc.ID, setup.Secret, code); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.DisableTOTP(f.ctx, rmID, acc.ID, "not-a-code"); !errors.Is(err, identity.ErrAccountLocked) {
		t.Fatalf("disable = %v, want committed lockout", err)
	}
}
