package iam_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	identity "github.com/fastabc/fastiam/iam"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/memory"
)

func TestStepUpRateLimitedAndIdleExpiredRejected(t *testing.T) {
	f := newAuthFixture(t, func(cfg *identity.AuthConfig) {
		cfg.LoginRateLimit = 2
		cfg.LoginRateWindow = 5 * time.Minute
	})
	ctx := f.ctx
	owner := f.bootstrapOwner("sec-owner@example.test", "StrongPass-2026!", "Owner")

	// Set an idle timeout of 60 seconds on the system realm.
	rm, err := f.st.GetRealm(ctx, domainid.SystemRealmID)
	if err != nil {
		t.Fatal(err)
	}
	rm.SessionPolicy.IdleTimeoutSeconds = 60
	if _, err := f.svc.Realms().UpdateRealm(ctx, rm); err != nil {
		t.Fatal(err)
	}

	login, err := f.svc.Login(ctx, domainid.LoginInput{
		RealmID: domainid.SystemRealmID, Identifier: owner.Email, Password: "StrongPass-2026!",
	})
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := f.svc.AuthenticateSession(ctx, domainid.SystemRealmID, login.Token)
	if err != nil {
		t.Fatal(err)
	}

	// Rate-limiting triggers after 2 failed attempts.
	for range 2 {
		_, err := f.svc.IssueStepUpToken(ctx, identity.StepUpInput{
			Principal: p, Action: "test.act", TargetID: "t1", Password: "wrong",
		})
		if !errors.Is(err, identity.ErrInvalidCredentials) {
			t.Fatalf("expected ErrInvalidCredentials, got %v", err)
		}
	}
	if _, err := f.svc.IssueStepUpToken(ctx, identity.StepUpInput{
		Principal: p, Action: "test.act", TargetID: "t1", Password: "StrongPass-2026!",
	}); !errors.Is(err, identity.ErrRateLimited) {
		t.Fatalf("3rd step-up expected ErrRateLimited, got %v", err)
	}

	// Advance clock past idle timeout (and rate limit window) -> idle-expired session must fail step-up.
	f.now = f.now.Add(10 * time.Minute)
	if _, err := f.svc.IssueStepUpToken(ctx, identity.StepUpInput{
		Principal: p, Action: "test.act", TargetID: "t1", Password: "StrongPass-2026!",
	}); !errors.Is(err, identity.ErrSessionExpired) {
		t.Fatalf("idle-expired session step-up expected ErrSessionExpired, got %v", err)
	}
}

func TestIdPEndpointsChangedBlocksSecretReuseOnIssuerOrAuxURLChange(t *testing.T) {
	f := newAuthFixture(t)
	ctx := f.ctx
	f.ensureSystemRealm()

	if _, err := f.svc.IdPs().UpsertOAuthProvider(ctx, domainid.SystemRealmID, identity.OAuthIdPInput{
		ID: "gh", Name: "GitHub", Kind: domainid.IdPKindGitHub, Enabled: true,
		Config: identity.OAuthIdPConfig{
			ClientID: "cid", ClientSecret: "sec-1", Issuer: "https://github.com",
			GitHubEmailsURL: "https://api.github.com/user/emails",
		},
	}); err != nil {
		t.Fatal(err)
	}
	// Changing Issuer without supplying ClientSecret must be rejected.
	if _, err := f.svc.IdPs().UpsertOAuthProvider(ctx, domainid.SystemRealmID, identity.OAuthIdPInput{
		ID: "gh", Name: "GitHub", Kind: domainid.IdPKindGitHub, Enabled: true,
		Config: identity.OAuthIdPConfig{
			ClientID: "cid", Issuer: "https://evil.example.test",
			GitHubEmailsURL: "https://api.github.com/user/emails",
		},
	}); !errors.Is(err, identity.ErrInvalidIdP) {
		t.Fatalf("Issuer change reused secret: %v", err)
	}
	// Changing GitHubEmailsURL without supplying ClientSecret must be rejected.
	if _, err := f.svc.IdPs().UpsertOAuthProvider(ctx, domainid.SystemRealmID, identity.OAuthIdPInput{
		ID: "gh", Name: "GitHub", Kind: domainid.IdPKindGitHub, Enabled: true,
		Config: identity.OAuthIdPConfig{
			ClientID: "cid", Issuer: "https://github.com",
			GitHubEmailsURL: "https://evil.example.test/emails",
		},
	}); !errors.Is(err, identity.ErrInvalidIdP) {
		t.Fatalf("GitHubEmailsURL change reused secret: %v", err)
	}
}

func TestInvitationRejectsPATPrincipalAndSelfRegisterRateLimited(t *testing.T) {
	f := newAuthFixture(t, func(cfg *identity.AuthConfig) {
		cfg.LoginRateLimit = 2
		cfg.LoginRateWindow = 5 * time.Minute
	})
	ctx := f.ctx
	owner := f.bootstrapOwner("inv-owner@example.test", "StrongPass-2026!", "Owner")

	invSvc := identity.NewInvitationService(f.svc)
	patCtx := domainid.WithPrincipal(ctx, domainid.Principal{
		RealmID:        domainid.SystemRealmID,
		AccountID:      owner.ID,
		Kind:           domainid.AccountKindHuman,
		CredentialKind: domainid.AuthenticatedPAT,
		CredentialID:   "cred_1",
	})
	if _, _, err := invSvc.Create(patCtx, domainid.InvitationSpec{
		RealmID: domainid.SystemRealmID, ScopeID: authz.RootScopeID, Email: "x@example.test",
	}); !errors.Is(err, identity.ErrForbidden) {
		t.Fatalf("PAT principal created invitation: %v", err)
	}

	// Self-registration rate limiting & invalid email error classification.
	f.createRealm("pub", "scope_pub", []string{"app:docs.read"}, true)
	meta := domain.RequestMeta{IP: "203.0.113.10"}
	if _, err := f.svc.SelfRegister(ctx, "pub", identity.SelfRegisterInput{Email: "bad-email", Password: "StrongPass-2026!"}, meta); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("invalid email expected domain.ErrInvalid, got %v", err)
	}
	if _, err := f.svc.SelfRegister(ctx, "pub", identity.SelfRegisterInput{Email: "u1@example.test", Password: "StrongPass-2026!"}, meta); err != nil {
		t.Fatalf("2nd registration attempt failed: %v", err)
	}
	if _, err := f.svc.SelfRegister(ctx, "pub", identity.SelfRegisterInput{Email: "u2@example.test", Password: "StrongPass-2026!"}, meta); !errors.Is(err, identity.ErrRateLimited) {
		t.Fatalf("3rd registration attempt expected ErrRateLimited, got %v", err)
	}
}

type emptySetupHasher struct{ password.PBKDF2Hasher }

func (emptySetupHasher) Hash(string) (string, error) { return "", nil }

func TestNewAuthServiceRejectsUnusableHasher(t *testing.T) {
	cfg := testAuthConfig()
	cfg.Hasher = password.PBKDF2Hasher{Iterations: 1}
	if svc, err := identity.NewAuthService(memory.New(), nil, cfg); svc != nil || !errors.Is(err, password.ErrInvalidIterations) {
		t.Fatalf("invalid hasher: svc non-nil=%v, err=%v", svc != nil, err)
	}
	cfg.Hasher = emptySetupHasher{}
	if svc, err := identity.NewAuthService(memory.New(), nil, cfg); svc != nil || err == nil {
		t.Fatalf("empty hash: svc non-nil=%v, err=%v", svc != nil, err)
	}
}

type retryOnceStore struct {
	storage.Store
	retried atomic.Bool
}

var errForceRetryRollback = errors.New("force retry rollback")

func (r *retryOnceStore) WithTx(ctx context.Context, fn func(storage.Store) error) error {
	err := r.Store.WithTx(ctx, func(tx storage.Store) error {
		if err := fn(tx); err != nil {
			return err
		}
		if r.retried.CompareAndSwap(false, true) {
			return errForceRetryRollback
		}
		return nil
	})
	if errors.Is(err, errForceRetryRollback) {
		return r.Store.WithTx(ctx, fn)
	}
	return err
}

func TestLoginLockoutSurvivesTxRetry(t *testing.T) {
	f := newAuthFixture(t)
	ctx := f.ctx
	rm := f.createRealm("lock_rm", "sc_lock", []string{"app:*"}, false)
	pol := rm.AuthPolicy
	pol.PasswordPolicy.MaxFailedAttempts = 2
	pol.PasswordPolicy.LockDurationMinutes = 5
	rm.AuthPolicy = pol
	if _, err := f.svc.Realms().UpdateRealm(ctx, rm); err != nil {
		t.Fatal(err)
	}
	acc := domainid.Account{
		ID: "acc_retry", RealmID: rm.ID, Email: "retry@example.test", DisplayName: "Retry",
		Kind: domainid.AccountKindHuman, AdminState: domainid.AccountAdminEnabled,
		CreatedAt: f.now, UpdatedAt: f.now,
	}
	if err := f.st.CreateAccount(ctx, acc); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.SetPassword(ctx, rm.ID, acc.ID, "StrongPass-2026!"); err != nil {
		t.Fatal(err)
	}
	cfg := fastTestAuthConfig(func() time.Time { return f.now })
	svc, err := identity.NewAuthService(&retryOnceStore{Store: f.st}, nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Login(ctx, domainid.LoginInput{RealmID: rm.ID, Identifier: acc.Email, Password: "wrong-password-1"}); !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("first bad login = %v", err)
	}
	if _, err := svc.Login(ctx, domainid.LoginInput{RealmID: rm.ID, Identifier: acc.Email, Password: "wrong-password-2"}); !errors.Is(err, identity.ErrAccountLocked) {
		t.Fatalf("second bad login want ErrAccountLocked, got %v", err)
	}
	got, err := f.st.GetAccount(ctx, rm.ID, acc.ID)
	if err != nil || got.LockedUntil == nil {
		t.Fatalf("expected LockedUntil set after tx retry, got %+v err=%v", got.LockedUntil, err)
	}
}
