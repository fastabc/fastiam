package iam_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	identity "github.com/fastabc/fastiam/iam"
	storage "github.com/fastabc/fastiam/store"
)

func TestInvitationServiceRegisterAcceptRoleDigestReissueAndGuards(t *testing.T) {
	f := newAuthFixture(t)
	ctx := f.ctx
	owner := f.bootstrapOwner("admin@fastdash.local", "AdminPass-2026!", "Admin")
	f.createRealm("acme", "org_acme", []string{"docs:pages.read"}, false)
	_ = f.st.UpsertRole(ctx, authz.PolicyRole{ID: "role_reader", RealmID: "acme", ScopeID: "org_acme", Name: "Reader", Rules: map[string]authz.Effect{"docs:pages.read": authz.EffectAllow}})
	_ = f.st.UpsertRole(ctx, authz.PolicyRole{ID: "role_editor", RealmID: "acme", ScopeID: "org_acme", Name: "Editor", Rules: map[string]authz.Effect{"docs:pages.read": authz.EffectAllow}})

	invSvc := identity.NewInvitationService(f.svc)
	adminCtx := domainid.WithPrincipal(ctx, domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: owner.ID, SessionID: "sess_admin", Kind: domainid.AccountKindHuman, CredentialKind: domainid.AuthenticatedSession})

	// Validation, authorizer, self-invite, and role-cycle guards.
	if _, _, err := invSvc.Create(ctx, domainid.InvitationSpec{RealmID: domainid.SystemRealmID, ScopeID: authz.RootScopeID}); !errors.Is(err, identity.ErrForbidden) {
		t.Fatalf("missing principal: %v", err)
	}
	denySvc := identity.NewInvitationService(f.svc).WithAuthorizer(func(context.Context, storage.Store, domainid.Principal, string, string, string) error {
		return identity.ErrForbidden
	})
	if _, _, err := denySvc.Create(adminCtx, domainid.InvitationSpec{RealmID: "acme", ScopeID: "org_acme"}); !errors.Is(err, identity.ErrForbidden) {
		t.Fatalf("custom authorizer: %v", err)
	}
	for _, bad := range []domainid.InvitationSpec{
		{RealmID: "BAD!", ScopeID: "root"},
		{RealmID: "system", ScopeID: "root", Email: "not-an-email"},
		{RealmID: "system", ScopeID: "root", Email: "a@b.c", MaxUses: 2},
		{RealmID: "system", ScopeID: "root", Email: "a@b.c", AccountID: "acc_1"},
		{RealmID: "system", ScopeID: "root", TTL: 31 * 24 * time.Hour},
	} {
		if _, _, err := invSvc.Create(adminCtx, bad); !errors.Is(err, identity.ErrInvalidInvitation) {
			t.Errorf("bad invite %+v: %v", bad, err)
		}
	}
	if _, err := invSvc.List(adminCtx, storage.InvitationFilter{RealmID: "system", Status: "bogus"}); !errors.Is(err, identity.ErrInvalidInvitation) {
		t.Fatalf("bad status: %v", err)
	}
	if _, _, err := invSvc.Create(adminCtx, domainid.InvitationSpec{RealmID: domainid.SystemRealmID, ScopeID: authz.RootScopeID, AccountID: owner.ID}); !errors.Is(err, identity.ErrForbidden) {
		t.Fatalf("self-invite: %v", err)
	}
	_ = f.st.UpsertRole(ctx, authz.PolicyRole{ID: "r_cyc_a", RealmID: "acme", ScopeID: "org_acme", Name: "A", InheritsFrom: "r_cyc_b", Rules: map[string]authz.Effect{"docs:pages.read": authz.EffectAllow}})
	_ = f.st.UpsertRole(ctx, authz.PolicyRole{ID: "r_cyc_b", RealmID: "acme", ScopeID: "org_acme", Name: "B", InheritsFrom: "r_cyc_a", Rules: map[string]authz.Effect{"docs:pages.read": authz.EffectAllow}})
	if _, _, err := invSvc.Create(adminCtx, domainid.InvitationSpec{RealmID: "acme", ScopeID: "org_acme", RoleID: "r_cyc_a"}); !errors.Is(err, identity.ErrInvalidInvitation) {
		t.Fatalf("role cycle: %v", err)
	}

	// Email-bound registration + wrong email + 5-way concurrent redemption.
	inv, proof, err := invSvc.Create(adminCtx, domainid.InvitationSpec{RealmID: "acme", ScopeID: "org_acme", Email: "invitee@acme.test", RoleID: "role_reader", TTL: time.Hour})
	if err != nil || inv.TokenHash != "" || proof == "" {
		t.Fatalf("Create: inv=%+v proof=%q err=%v", inv, proof, err)
	}
	if _, err := invSvc.Register(ctx, "acme", identity.InvitationRegisterInput{Token: proof, Email: "wrong@acme.test", Password: "InviteePass-2026!"}, domain.RequestMeta{}); !errors.Is(err, identity.ErrInvitationUnavailable) {
		t.Fatalf("wrong email: %v", err)
	}
	var wg sync.WaitGroup
	var successes atomic.Int32
	var regResult identity.InvitationRegisterResult
	var resMu sync.Mutex
	for range 5 {
		wg.Go(func() {
			r, e := invSvc.Register(ctx, "acme", identity.InvitationRegisterInput{
				Token: proof, Email: "invitee@acme.test", DisplayName: "Invitee", Password: "InviteePass-2026!",
			}, domain.RequestMeta{IP: "198.51.100.20", HTTPS: true})
			if e == nil {
				successes.Add(1)
				resMu.Lock()
				regResult = r
				resMu.Unlock()
			} else if !errors.Is(e, identity.ErrInvitationUnavailable) && !errors.Is(e, domain.ErrConflict) {
				t.Errorf("concurrent register: %v", e)
			}
		})
	}
	wg.Wait()
	if successes.Load() != 1 || regResult.Binding == nil || regResult.Binding.RoleID != "role_reader" {
		t.Fatalf("concurrent register: successes=%d res=%+v", successes.Load(), regResult)
	}

	// Targeted invite + RoleDigest invalidation on role mutation + Reissue + Accept.
	inv2, proof2, err := invSvc.Create(adminCtx, domainid.InvitationSpec{RealmID: "acme", ScopeID: "org_acme", AccountID: regResult.Account.ID, RoleID: "role_editor"})
	if err != nil {
		t.Fatal(err)
	}
	_ = f.st.UpsertRole(ctx, authz.PolicyRole{ID: "role_editor", RealmID: "acme", ScopeID: "org_acme", Name: "Editor+", Rules: map[string]authz.Effect{"docs:pages.read": authz.EffectAllow, "docs:pages.write": authz.EffectAllow}})
	inviteeCtx := domainid.WithPrincipal(ctx, domainid.Principal{RealmID: "acme", AccountID: regResult.Account.ID, SessionID: regResult.Session.ID, Kind: domainid.AccountKindHuman, CredentialKind: domainid.AuthenticatedSession})
	if _, err := invSvc.Accept(inviteeCtx, proof2); !errors.Is(err, identity.ErrInvitationUnavailable) {
		t.Fatalf("tampered role digest: %v", err)
	}
	reissued, proof3, err := invSvc.Reissue(adminCtx, "acme", inv2.ID)
	if err != nil || reissued.ID == inv2.ID {
		t.Fatalf("Reissue: %+v err=%v", reissued, err)
	}
	if _, err := invSvc.Accept(inviteeCtx, proof2); !errors.Is(err, identity.ErrInvitationUnavailable) {
		t.Fatalf("old proof after reissue: %v", err)
	}
	if bnd, err := invSvc.Accept(inviteeCtx, proof3); err != nil || bnd == nil || bnd.RoleID != "role_editor" {
		t.Fatalf("Accept reissued: %+v err=%v", bnd, err)
	}

	// Open invite without email rejected, email-bound omitted email inherited, List + Revoke (no existence oracle).
	inv3, proof4, err := invSvc.Create(adminCtx, domainid.InvitationSpec{RealmID: "acme", ScopeID: "org_acme", MaxUses: 5})
	if err != nil || proof4 == "" {
		t.Fatal(err)
	}
	if _, err := invSvc.Register(ctx, "acme", identity.InvitationRegisterInput{Token: proof4, DisplayName: "No Email", Password: "InviteePass-2026!"}, domain.RequestMeta{}); !errors.Is(err, identity.ErrInvalidInvitation) {
		t.Fatalf("open invite no email: %v", err)
	}
	_, proofBound, _ := invSvc.Create(adminCtx, domainid.InvitationSpec{RealmID: "acme", ScopeID: "org_acme", Email: "bound-omit@acme.test", RoleID: "role_reader"})
	if boundRes, err := invSvc.Register(ctx, "acme", identity.InvitationRegisterInput{Token: proofBound, DisplayName: "Bound", Password: "InviteePass-2026!"}, domain.RequestMeta{IP: "198.51.100.21", HTTPS: true}); err != nil || boundRes.Account.Email != "bound-omit@acme.test" {
		t.Fatalf("bound omit email: %+v err=%v", boundRes, err)
	}
	if page, err := invSvc.List(adminCtx, storage.InvitationFilter{RealmID: "acme"}); err != nil || page.Total < 5 {
		t.Fatalf("List: total=%d err=%v", page.Total, err)
	}
	if err := invSvc.Revoke(adminCtx, "acme", inv3.ID); err != nil {
		t.Fatal(err)
	}
	for _, em := range []string{"afterrevoke@acme.test", ""} {
		if _, err := invSvc.Register(ctx, "acme", identity.InvitationRegisterInput{Token: proof4, Email: em, Password: "InviteePass-2026!"}, domain.RequestMeta{}); !errors.Is(err, identity.ErrInvitationUnavailable) {
			t.Fatalf("post-revoke register (%q): %v", em, err)
		}
	}
}

type invitationAuditSink func(context.Context, domainaudit.Event)

func (fn invitationAuditSink) OnAuditEvent(ctx context.Context, ev domainaudit.Event) { fn(ctx, ev) }

func TestInvitationAuditSinkReadsCommittedSource(t *testing.T) {
	f := newAuthFixture(t)
	ctx, cancel := context.WithTimeout(f.ctx, 3*time.Second)
	defer cancel()
	owner := f.bootstrapOwner("owner@example.test", "Owner-Test-2026!", "Owner")
	admin := domainid.WithPrincipal(ctx, domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: owner.ID, SessionID: "sess_admin", Kind: domainid.AccountKindHuman, CredentialKind: domainid.AuthenticatedSession})
	svc := identity.NewInvitationService(f.svc)
	var seen []string
	var actions []string
	f.svc.Audit().AddSink(invitationAuditSink(func(ctx context.Context, ev domainaudit.Event) {
		if ev.ResourceType != "invitation" {
			return
		}
		inv, err := f.st.GetInvitation(ctx, ev.RealmID, ev.ResourceID)
		if err != nil || inv.ID != ev.ResourceID || ev.ID == "" || ev.Result != domainaudit.OutcomeSuccess {
			t.Errorf("source was not committed at sink: %+v, %v", ev, err)
		}
		if ev.ActorID != owner.ID || ev.ScopeID != authz.RootScopeID || ev.RealmID != domainid.SystemRealmID {
			t.Fatalf("unexpected scope/actor for %s", ev.Action)
		}
		if ev.Action == domainaudit.ActionInvitationRevoke && inv.Status != domainid.InvitationRevoked {
			t.Fatal("revoke observer saw uncommitted state")
		}
		actions = append(actions, ev.Action)
		seen = append(seen, inv.ID)
	}))
	inv, _, err := svc.Create(admin, domainid.InvitationSpec{RealmID: domainid.SystemRealmID, ScopeID: authz.RootScopeID, Email: "invitee@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	next, _, err := svc.Reissue(admin, domainid.SystemRealmID, inv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Revoke(admin, domainid.SystemRealmID, next.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.Revoke(admin, domainid.SystemRealmID, next.ID); err == nil {
		t.Fatal("duplicate revoke unexpectedly accepted")
	}
	wantActions := strings.Join([]string{domainaudit.ActionInvitationCreate, domainaudit.ActionInvitationReissue, domainaudit.ActionInvitationRevoke}, ",")
	if strings.Join(actions, ",") != wantActions || len(seen) != 3 || seen[0] != inv.ID || seen[1] != next.ID || seen[2] != next.ID {
		t.Fatalf("wrong commit notifications %v", seen)
	}
}
