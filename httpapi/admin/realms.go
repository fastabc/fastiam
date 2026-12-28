package admin

import (
	"slices"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/iam"
)

func (c *request) listRealms() (any, error) {
	realms, err := c.tx.ListRealms(c.ctx)
	if err != nil {
		return nil, err
	}
	for i := range realms {
		realms[i].Metadata = nil
	}
	return domain.NewPage(realms), nil
}

func (c *request) createRealm() (any, error) {
	var in struct {
		id.RealmSpec
		CreateRoot *scopeInput `json:"create_root_scope"`
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	if in.Metadata != nil {
		return nil, domain.ErrInvalid
	}
	if in.CreateRoot != nil {
		if in.RootScopeID != "" {
			return nil, domain.ErrInvalid
		}
		n, err := c.newScope(*in.CreateRoot)
		if err != nil {
			return nil, err
		}
		in.RootScopeID = n.ID
	}
	if in.RootScopeID == "" {
		in.RootScopeID = authz.RootScopeID
	}
	rm, err := c.rt.Realms.CreateRealmOnTx(c.ctx, c.tx, in.RealmSpec)
	if err != nil {
		return nil, err
	}
	if err := c.validateDefaults(rm, rm.AuthPolicy.DefaultRoleIDs); err != nil {
		return nil, err
	}
	c.event.RealmID, c.event.ResourceID, c.event.ScopeID = rm.ID, rm.ID, rm.RootScopeID
	return rm, nil
}

func (c *request) validateDefaults(rm id.Realm, roles []string) error {
	if len(roles) == 0 {
		return nil
	}
	if err := c.require("iam:bindings.write", rm.RootScopeID); err != nil {
		return err
	}
	for _, rid := range roles {
		if rid == id.SystemOwnerRoleID {
			return iam.ErrForbidden
		}
		b := authz.PolicyBinding{RealmID: rm.ID, ScopeID: rm.RootScopeID, SubjectType: authz.SubjectTypeAccount, SubjectID: c.actor.AccountID, RoleID: rid}
		if err := c.rt.Policy.ValidateBindingWrite(c.ctx, c.tx, c.actor, b); err != nil {
			return err
		}
	}
	return nil
}

func (c *request) persistRealm(before, rm id.Realm) (id.Realm, error) {
	_, after, err := c.rt.Realms.UpdateRealmOnTx(c.ctx, c.tx, rm)
	if err != nil {
		return after, err
	}
	if !slices.Equal(before.AuthPolicy.DefaultRoleIDs, after.AuthPolicy.DefaultRoleIDs) || before.RootScopeID != after.RootScopeID {
		if err := c.validateDefaults(after, after.AuthPolicy.DefaultRoleIDs); err != nil {
			return after, err
		}
	}
	c.event.RealmID, c.event.ResourceID, c.event.ScopeID = after.ID, after.ID, after.RootScopeID
	after.Metadata = nil
	return after, nil
}

func (c *request) updateRealm() (any, error) {
	before, err := c.tx.GetRealm(c.ctx, c.id)
	if err != nil {
		return nil, err
	}
	rm := before.Clone()
	var in struct {
		Name        *string           `json:"name"`
		Description *string           `json:"description"`
		Enabled     *bool             `json:"enabled"`
		Root        *string           `json:"root_scope_id"`
		Boundary    []string          `json:"boundary"`
		Auth        *id.AuthPolicy    `json:"auth_policy"`
		Session     *id.SessionPolicy `json:"session_policy"`
	}
	in.Auth, in.Session = &rm.AuthPolicy, &rm.SessionPolicy
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	if in.Name != nil {
		rm.Name = *in.Name
	}
	if in.Description != nil {
		rm.Description = *in.Description
	}
	if in.Enabled != nil {
		rm.Enabled = *in.Enabled
	}
	if in.Root != nil {
		rm.RootScopeID = *in.Root
	}
	if in.Boundary != nil {
		rm.Boundary = in.Boundary
	}
	return c.persistRealm(before, rm)
}

type policyBundle struct {
	Auth    id.AuthPolicy    `json:"auth_policy"`
	Session id.SessionPolicy `json:"session_policy"`
}

func (c *request) getAuthPolicy() (any, error) {
	return policyBundle{c.realm.AuthPolicy, c.realm.SessionPolicy}, nil
}

func (c *request) updateAuthPolicy() (any, error) {
	rm := c.realm.Clone()
	in := policyBundle{rm.AuthPolicy, rm.SessionPolicy}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	rm.AuthPolicy, rm.SessionPolicy = in.Auth, in.Session
	after, err := c.persistRealm(c.realm, rm)
	if err != nil {
		return nil, err
	}
	return policyBundle{after.AuthPolicy, after.SessionPolicy}, nil
}
