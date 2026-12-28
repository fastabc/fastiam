package iam_test

import (
	"errors"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	identity "github.com/fastabc/fastiam/iam"
)

func TestCheckLastSystemAdminDirectAndNestedGroups(t *testing.T) {
	f := newAuthFixture(t)
	ctx := f.ctx
	owner1 := f.bootstrapOwner("owner1@fastdash.local", "OwnerPass-2026!", "Owner 1")

	if err := identity.CheckLastSystemAdminExcludingGroup(ctx, f.st, "grp_none", ""); err != nil {
		t.Fatalf("CheckLastSystemAdminExcludingGroup: %v", err)
	}
	if err := identity.CheckLastSystemAdmin(ctx, f.st, owner1.ID, ""); !errors.Is(err, identity.ErrLastSystemAdmin) {
		t.Fatalf("sole owner: %v", err)
	}

	// Expiring owner does not satisfy permanent last-admin protection.
	exp := f.now.Add(24 * time.Hour)
	_ = f.st.CreateAccount(ctx, domainid.Account{ID: "acc_temp", RealmID: domainid.SystemRealmID, Kind: domainid.AccountKindHuman, Email: "temp@fastdash.local", DisplayName: "Temp", AdminState: domainid.AccountAdminEnabled, ExpiresAt: &exp})
	_ = f.st.CreateBinding(ctx, authz.PolicyBinding{ID: "bnd_temp", ScopeID: authz.RootScopeID, RealmID: domainid.SystemRealmID, SubjectType: authz.SubjectTypeAccount, SubjectID: "acc_temp", RoleID: domainid.SystemOwnerRoleID})
	if err := identity.CheckLastSystemAdminAt(ctx, f.st, owner1.ID, "", "", "", f.now); !errors.Is(err, identity.ErrLastSystemAdmin) {
		t.Fatalf("expiring owner: %v", err)
	}

	// Permanent owner2 via nested child group satisfies protection, then becomes protected once owner1 binding is removed.
	_ = f.st.CreateAccount(ctx, domainid.Account{ID: "acc_owner2", RealmID: domainid.SystemRealmID, Kind: domainid.AccountKindHuman, Email: "owner2@fastdash.local", DisplayName: "Owner 2", AdminState: domainid.AccountAdminEnabled})
	_ = f.st.CreateGroup(ctx, domainid.Group{ID: "grp_root_admins", RealmID: domainid.SystemRealmID, ScopeID: authz.RootScopeID, Name: "Root Admins"})
	_ = f.st.CreateGroup(ctx, domainid.Group{ID: "grp_sre", RealmID: domainid.SystemRealmID, ScopeID: authz.RootScopeID, ParentID: "grp_root_admins", Name: "SRE", MemberIDs: []string{"acc_owner2"}})
	_ = f.st.CreateBinding(ctx, authz.PolicyBinding{ID: "bnd_grp_owners", ScopeID: authz.RootScopeID, RealmID: domainid.SystemRealmID, SubjectType: authz.SubjectTypeGroup, SubjectID: "grp_root_admins", RoleID: domainid.SystemOwnerRoleID})
	if err := identity.CheckLastSystemAdminAt(ctx, f.st, owner1.ID, "", "", "", f.now); err != nil {
		t.Fatalf("nested group owner: %v", err)
	}

	allBnd, _ := f.st.ListBindingsByScopes(ctx, domainid.SystemRealmID, []string{authz.RootScopeID})
	for _, b := range allBnd {
		if b.SubjectType == authz.SubjectTypeAccount && b.SubjectID == owner1.ID {
			_ = f.st.DeleteBinding(ctx, b.ID)
		}
	}
	if err := identity.CheckLastSystemAdminAt(ctx, f.st, "", "", "grp_sre", "", f.now); !errors.Is(err, identity.ErrLastSystemAdmin) {
		t.Fatalf("deleting last admin child group: %v", err)
	}
	if err := identity.CheckLastSystemAdminAt(ctx, f.st, "", "", "grp_sre", "acc_owner2", f.now); !errors.Is(err, identity.ErrLastSystemAdmin) {
		t.Fatalf("removing last admin from child group: %v", err)
	}

	// Conditional role_system_owner does not satisfy unconditional protection.
	ownerRole, _ := f.st.GetRole(ctx, domainid.SystemOwnerRoleID)
	ownerRole.ConditionJSON = `{"op":"eq","field":"env.ip","value":"10.0.0.1"}`
	_ = f.st.UpsertRole(ctx, ownerRole)
	if err := identity.CheckLastSystemAdminAt(ctx, f.st, "", "", "", "", f.now); !errors.Is(err, identity.ErrLastSystemAdmin) {
		t.Fatalf("conditional owner role: %v", err)
	}
}
