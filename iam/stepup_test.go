package iam_test

import (
	"errors"
	"testing"
	"time"

	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/authkit/totp"
	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	identity "github.com/fastabc/fastiam/iam"
)

func TestStepUpTokenBindingAndSingleUse(t *testing.T) {
	ctx := t.Context()
	f := newAuthFixture(t)
	st, svc := f.st, f.svc
	if err := st.CreateScopeNode(ctx, authz.ScopeNode{ID: authz.RootScopeID, Slug: "root", Kind: "root", Name: "Root"}); err != nil && !errors.Is(err, domain.ErrConflict) {
		t.Fatal(err)
	}
	if err := st.CreateRealm(ctx, domainid.Realm{ID: domainid.SystemRealmID, Name: "System", System: true, Enabled: true, RootScopeID: authz.RootScopeID, AuthPolicy: domainid.DefaultAuthPolicy(), SessionPolicy: domainid.DefaultSessionPolicy(domainid.SystemRealmID, "/")}); err != nil {
		t.Fatal(err)
	}
	pwHash, err := (password.PBKDF2Hasher{Iterations: 1000}).Hash("StrongPass-2026!")
	if err != nil {
		t.Fatal(err)
	}
	acc := domainid.Account{ID: "acc_stepup", RealmID: domainid.SystemRealmID, Email: "op@example.test", AdminState: domainid.AccountAdminEnabled}
	if err := st.CreateAccount(ctx, acc); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCredential(ctx, domainid.Credential{ID: "cred_pw", RealmID: domainid.SystemRealmID, AccountID: acc.ID, Type: domainid.CredentialTypePassword, SecretHash: pwHash}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, domainid.Session{ID: "sess_1", RealmID: domainid.SystemRealmID, AccountID: acc.ID, TokenHash: "tok_h_1", ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	p := domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: acc.ID, SessionID: "sess_1", Kind: domainid.AccountKindHuman, CredentialKind: domainid.AuthenticatedSession}

	if _, err := svc.IssueStepUpToken(ctx, identity.StepUpInput{Principal: domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: acc.ID}, Action: "acme:certs.export_key", TargetID: "c1", Password: "StrongPass-2026!"}); !errors.Is(err, identity.ErrForbidden) {
		t.Fatalf("non-interactive session issued step-up: %v", err)
	}
	if _, err := svc.IssueStepUpToken(ctx, identity.StepUpInput{Principal: p, Action: "acme:certs.export_key", TargetID: "c1", Password: "wrong"}); !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("wrong password accepted: %v", err)
	}
	if err := svc.ConsumeStepUpToken(ctx, p.SessionID, p.RealmID, p.AccountID, "acme:certs.export_key", "c1", ""); !errors.Is(err, identity.ErrStepUpRequired) {
		t.Fatalf("empty proof = %v, want ErrStepUpRequired", err)
	}

	res, err := svc.IssueStepUpToken(ctx, identity.StepUpInput{Principal: p, Action: "acme:certs.export_key", TargetID: "c1", Password: "StrongPass-2026!"})
	if err != nil || res.Proof == "" {
		t.Fatalf("IssueStepUpToken: %+v %v", res, err)
	}
	if err := svc.ConsumeStepUpToken(ctx, p.SessionID, p.RealmID, p.AccountID, "acme:certs.export_key", "c2", res.Proof); !errors.Is(err, identity.ErrStepUpInvalid) {
		t.Fatalf("mismatched target = %v, want ErrStepUpInvalid", err)
	}
	if err := svc.ConsumeStepUpToken(ctx, p.SessionID, p.RealmID, p.AccountID, "acme:certs.export_key", "c1", res.Proof); !errors.Is(err, identity.ErrStepUpInvalid) {
		t.Fatalf("replay = %v, want ErrStepUpInvalid", err)
	}

	res2, err := svc.IssueStepUpToken(ctx, identity.StepUpInput{Principal: p, Action: "acme:certs.export_key", TargetID: "c1", Password: "StrongPass-2026!"})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.ConsumeStepUpToken(ctx, p.SessionID, p.RealmID, p.AccountID, "acme:certs.export_key", "c1", res2.Proof); err != nil {
		t.Fatalf("valid consume failed: %v", err)
	}
	if err := svc.ConsumeStepUpToken(ctx, p.SessionID, p.RealmID, p.AccountID, "acme:certs.export_key", "c1", res2.Proof); !errors.Is(err, identity.ErrStepUpInvalid) {
		t.Fatalf("second consume succeeded: %v", err)
	}
}

func TestStepUpTOTPMFAEnforcement(t *testing.T) {
	ctx := t.Context()
	f := newAuthFixture(t)
	st, svc := f.st, f.svc
	if err := st.CreateScopeNode(ctx, authz.ScopeNode{ID: authz.RootScopeID, Slug: "root", Kind: "root", Name: "Root"}); err != nil && !errors.Is(err, domain.ErrConflict) {
		t.Fatal(err)
	}
	if err := st.CreateRealm(ctx, domainid.Realm{ID: domainid.SystemRealmID, Name: "System", System: true, Enabled: true, RootScopeID: authz.RootScopeID, AuthPolicy: domainid.DefaultAuthPolicy(), SessionPolicy: domainid.DefaultSessionPolicy(domainid.SystemRealmID, "/")}); err != nil {
		t.Fatal(err)
	}
	pwHash, err := (password.PBKDF2Hasher{Iterations: 1000}).Hash("StrongPass-2026!")
	if err != nil {
		t.Fatal(err)
	}
	acc := domainid.Account{ID: "acc_totp_stepup", RealmID: domainid.SystemRealmID, Email: "cmd-admin@example.test", AdminState: domainid.AccountAdminEnabled}
	if err := st.CreateAccount(ctx, acc); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCredential(ctx, domainid.Credential{ID: "cred_pw_totp", RealmID: domainid.SystemRealmID, AccountID: acc.ID, Type: domainid.CredentialTypePassword, SecretHash: pwHash}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, domainid.Session{ID: "sess_totp_1", RealmID: domainid.SystemRealmID, AccountID: acc.ID, TokenHash: "tok_h_totp_1", ExpiresAt: f.now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	p := domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: acc.ID, SessionID: "sess_totp_1", Kind: domainid.AccountKindHuman, CredentialKind: domainid.AuthenticatedSession}

	// 1. Before TOTP enrollment, method="totp" must fail with ErrTOTPEnrollmentRequired.
	if _, err := svc.IssueStepUpToken(ctx, identity.StepUpInput{
		Principal: p, Method: identity.StepUpMethodTOTP, Action: "workers.command.schedule", TargetID: "custom.command", TOTPCode: "123456",
	}); !errors.Is(err, identity.ErrTOTPEnrollmentRequired) {
		t.Fatalf("unenrolled totp step-up = %v, want ErrTOTPEnrollmentRequired", err)
	}

	// 2. Password-only step-up proof must be REJECTED by ConsumeStepUpTokenTOTP.
	pwProof, err := svc.IssueStepUpToken(ctx, identity.StepUpInput{
		Principal: p, Action: "workers.command.schedule", TargetID: "custom.command", Password: "StrongPass-2026!",
	})
	if err != nil || pwProof.TOTPVerified {
		t.Fatalf("password step-up = %+v err=%v", pwProof, err)
	}
	if err := svc.ConsumeStepUpTokenTOTP(ctx, p.SessionID, p.RealmID, p.AccountID, "workers.command.schedule", "custom.command", pwProof.Proof); !errors.Is(err, identity.ErrStepUpTOTPRequired) {
		t.Fatalf("password-only proof accepted by ConsumeStepUpTokenTOTP: %v", err)
	}

	// 3. Enroll TOTP for the operator.
	setup, err := svc.SetupTOTP(ctx, domainid.SystemRealmID, acc.ID)
	if err != nil {
		t.Fatal(err)
	}
	enrollCode, err := totp.GenerateCode(setup.Secret, f.now)
	if err != nil {
		t.Fatal(err)
	}
	enableRes, err := svc.EnableTOTP(ctx, domainid.SystemRealmID, acc.ID, setup.Secret, enrollCode)
	if err != nil || !enableRes.Enabled {
		t.Fatalf("EnableTOTP: %+v err=%v", enableRes, err)
	}
	f.now = f.now.Add(35 * time.Second)

	// 4. Recovery code must NOT be accepted for method="totp".
	if _, err := svc.IssueStepUpToken(ctx, identity.StepUpInput{
		Principal: p, Method: identity.StepUpMethodTOTP, Action: "workers.command.schedule", TargetID: "custom.command", TOTPCode: enableRes.RecoveryCodes[0],
	}); !errors.Is(err, identity.ErrInvalidTOTP) {
		t.Fatalf("recovery code accepted for totp step-up: %v", err)
	}

	// 5. Valid live 6-digit TOTP code succeeds WITHOUT password (also works for OAuth accounts).
	liveCode, err := totp.GenerateCode(setup.Secret, f.now)
	if err != nil {
		t.Fatal(err)
	}
	totpProof, err := svc.IssueStepUpToken(ctx, identity.StepUpInput{
		Principal: p, Method: identity.StepUpMethodTOTP, Action: "workers.command.schedule", TargetID: "custom.command", TOTPCode: liveCode,
	})
	if err != nil || !totpProof.TOTPVerified || totpProof.Method != identity.StepUpMethodTOTP {
		t.Fatalf("IssueStepUpToken(totp) = %+v err=%v", totpProof, err)
	}

	// 6. Same TOTP code cannot be replayed immediately.
	if _, err := svc.IssueStepUpToken(ctx, identity.StepUpInput{
		Principal: p, Method: identity.StepUpMethodTOTP, Action: "workers.command.schedule", TargetID: "custom.command", TOTPCode: liveCode,
	}); !errors.Is(err, identity.ErrTOTPReplayed) {
		t.Fatalf("replayed totp code = %v, want ErrTOTPReplayed", err)
	}

	// 7. ConsumeStepUpTokenTOTP succeeds once and rejects second use.
	if err := svc.ConsumeStepUpTokenTOTP(ctx, p.SessionID, p.RealmID, p.AccountID, "workers.command.schedule", "custom.command", totpProof.Proof); err != nil {
		t.Fatalf("ConsumeStepUpTokenTOTP failed: %v", err)
	}
	if err := svc.ConsumeStepUpTokenTOTP(ctx, p.SessionID, p.RealmID, p.AccountID, "workers.command.schedule", "custom.command", totpProof.Proof); !errors.Is(err, identity.ErrStepUpInvalid) {
		t.Fatalf("second ConsumeStepUpTokenTOTP = %v, want ErrStepUpInvalid", err)
	}
}
