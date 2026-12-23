package policy_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
)

func TestCheckManyRespectsBoundsAndRechecksCurrentAccount(t *testing.T) {
	st, _, eng := setupFixture(t)
	ctx := t.Context()
	actor := domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: "acc_subadmin"}
	reqs := []authz.PolicyRequest{
		{Principal: actor, Target: authz.EvalTarget{ScopeID: "prj_core"}, Permission: "orders:items.write"},
		{Principal: actor, Target: authz.EvalTarget{ScopeID: "prj_ro"}, Permission: "orders:items.write"},
		{Principal: actor, Target: authz.EvalTarget{ScopeID: "org_b"}, Permission: "orders:items.read"},
		{Principal: actor, Target: authz.EvalTarget{ScopeID: "prj_ro"}, Permission: "orders:items.read"},
	}
	want := []bool{true, false, false, true}
	if flags, err := eng.CheckMany(ctx, reqs); err != nil || !slices.Equal(flags, want) {
		t.Fatalf("batched flags=%v err=%v", flags, err)
	}
	st.reset()
	if err := st.WithSnapshot(ctx, func(tx storage.Store) error {
		got, err := eng.CheckManyOnSnapshot(ctx, tx, reqs)
		if err == nil && !slices.Equal(got, want) {
			t.Fatalf("same snapshot flags=%v", got)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n := st.counts.getAccount.Load(); n != 1 {
		t.Fatalf("expected a single current account read, got %d", n)
	}

	// Account status lives outside the compiled policy revision. Even a hot
	// policy snapshot must fetch it from its own transaction, not the login.
	if err := st.WithTx(ctx, func(tx storage.Store) error {
		a, err := tx.GetAccount(ctx, actor.RealmID, actor.AccountID)
		if err != nil {
			return err
		}
		a.AdminState = domainid.AccountAdminDisabled
		return tx.UpdateAccount(ctx, a)
	}); err != nil {
		t.Fatal(err)
	}
	if flags, err := eng.CheckMany(ctx, reqs); err != nil || !slices.Equal(flags, []bool{false, false, false, false}) {
		t.Fatalf("disabled account flags=%v err=%v", flags, err)
	}

	canceled, stop := context.WithCancel(ctx)
	stop()
	if flags, err := eng.CheckMany(canceled, reqs); flags != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled batch flags=%v err=%v", flags, err)
	}
}
