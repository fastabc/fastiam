package identity_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain/identity"
)

func TestEvaluateAccountAvailabilityClockBoundariesAndPrecedence(t *testing.T) {
	boundary := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	tMinus1 := boundary.Add(-time.Second)
	tPlus1 := boundary.Add(time.Second)

	expAcc := identity.Account{ID: "acc_exp", AdminState: identity.AccountAdminEnabled, ExpiresAt: &boundary}
	if av := identity.EvaluateAccountAvailability(expAcc, tMinus1); !av.Available || av.EffectiveStatus != identity.AccountEffectiveActive {
		t.Fatalf("ExpiresAt t-1s: %+v", av)
	}
	if av := identity.EvaluateAccountAvailability(expAcc, boundary); av.Available || av.EffectiveStatus != identity.AccountEffectiveExpired {
		t.Fatalf("ExpiresAt t: %+v", av)
	}
	if av := identity.EvaluateAccountAvailability(expAcc, tPlus1); av.Available || av.EffectiveStatus != identity.AccountEffectiveExpired {
		t.Fatalf("ExpiresAt t+1s: %+v", av)
	}

	lockAcc := identity.Account{ID: "acc_lock", AdminState: identity.AccountAdminEnabled, LockedUntil: &boundary}
	if av := identity.EvaluateAccountAvailability(lockAcc, tMinus1); av.Available || av.EffectiveStatus != identity.AccountEffectiveTempLocked {
		t.Fatalf("LockedUntil t-1s: %+v", av)
	}
	if av := identity.EvaluateAccountAvailability(lockAcc, boundary); !av.Available || av.EffectiveStatus != identity.AccountEffectiveActive {
		t.Fatalf("LockedUntil t: %+v", av)
	}

	disabledAndExpired := identity.Account{ID: "acc_dis", AdminState: identity.AccountAdminDisabled, ExpiresAt: &tMinus1}
	if av := identity.EvaluateAccountAvailability(disabledAndExpired, boundary); av.Available || av.EffectiveStatus != identity.AccountEffectiveDisabled {
		t.Fatalf("disabled precedence: %+v", av)
	}
	permLocked := identity.Account{ID: "acc_perm", AdminState: identity.AccountAdminLockedPermanent}
	if av := identity.EvaluateAccountAvailability(permLocked, boundary); av.Available || av.EffectiveStatus != identity.AccountEffectiveLockedPermanent {
		t.Fatalf("locked_permanent: %+v", av)
	}
}

func TestPrincipalContextAndRedaction(t *testing.T) {
	orig := identity.Principal{
		RealmID:   identity.SystemRealmID,
		AccountID: "acc_1",
		ClientID:  "cli_1",
		Ceiling: &identity.CredentialCeiling{
			OwnerID:     "acc_1",
			ScopeID:     "root",
			Permissions: []string{"iam:accounts.read"},
		},
	}
	ctx := identity.WithPrincipal(context.Background(), orig)
	orig.Ceiling.Permissions[0] = "mutated"

	got, ok := identity.PrincipalFrom(ctx)
	if !ok || got.Ceiling.Permissions[0] != "iam:accounts.read" {
		t.Fatalf("context principal mutated: %+v", got)
	}
	got.Ceiling.Permissions[0] = "mutated-again"
	got2, _ := identity.PrincipalFrom(ctx)
	if got2.Ceiling.Permissions[0] != "iam:accounts.read" {
		t.Fatalf("second read saw mutation: %+v", got2)
	}

	now := time.Now().UTC()
	for _, tc := range []struct {
		name   string
		val    any
		secret string
	}{
		{"client", identity.Client{ID: "c1", SecretHash: "TOP_SECRET_CLIENT_HASH"}, "TOP_SECRET_CLIENT_HASH"},
		{"idp", identity.IdentityProvider{ID: "idp1", ConfigCipher: "TOP_SECRET_CIPHER"}, "TOP_SECRET_CIPHER"},
		{"account", identity.Account{ID: "acc1", FailedLoginAttempts: 98765, LastLoginFailureAt: &now}, "98765"},
		{"credential", identity.Credential{ID: "cred1", SecretHash: "TOP_SECRET_CRED_HASH"}, "TOP_SECRET_CRED_HASH"},
		{"session", identity.Session{ID: "sess1", TokenHash: "TOP_SECRET_SESS_HASH"}, "TOP_SECRET_SESS_HASH"},
		{"invitation", identity.Invitation{ID: "inv1", TokenHash: "TOP_SECRET_INV_HASH", RoleDigest: "TOP_SECRET_DIGEST"}, "TOP_SECRET_INV_HASH"},
		{"oauth_code", identity.OAuthAuthCode{CodeHash: "TOP_SECRET_CODE_HASH"}, "TOP_SECRET_CODE_HASH"},
		{"oauth_token", identity.OAuthAccessToken{TokenHash: "TOP_SECRET_ACCESS_HASH"}, "TOP_SECRET_ACCESS_HASH"},
	} {
		raw, err := json.Marshal(tc.val)
		if err != nil {
			t.Fatalf("%s marshal: %v", tc.name, err)
		}
		if strings.Contains(string(raw), tc.secret) {
			t.Fatalf("%s leaked secret %q: %s", tc.name, tc.secret, string(raw))
		}
	}

	sp := identity.DefaultSessionPolicy(identity.SystemRealmID, "")
	if sp.CookiePath != "/" || sp.CookieName != "_iam_system_session" {
		t.Fatalf("unexpected default session policy: %+v", sp)
	}
	sp2 := identity.DefaultSessionPolicy("customers", "/admin/")
	if sp2.CookiePath != "/admin/" || sp2.CookieName != "_iam_customers_session" {
		t.Fatalf("unexpected base-path session policy: %+v", sp2)
	}
	t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	inv := identity.Invitation{Status: identity.InvitationPending, ExpiresAt: t0.Add(time.Hour)}
	if inv.StatusAt(t0) != identity.InvitationPending || inv.StatusAt(t0.Add(time.Hour)) != identity.InvitationExpired {
		t.Fatalf("unexpected invitation status boundary")
	}
}
