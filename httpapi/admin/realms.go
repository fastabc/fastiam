package admin

import (
	"encoding/json"
	"slices"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastkit/jsonx"
	"github.com/fastabc/fastkit/pagex"
)

func (c *request) listRealms() (any, error) {
	realms, err := c.tx.ListRealms(c.ctx)
	if err != nil {
		return nil, err
	}
	for i := range realms {
		realms[i].Metadata = nil
	}
	return pagex.NewPage(realms), nil
}

func (c *request) createRealm() (any, error) {
	var in struct {
		ID          string            `json:"id"`
		Name        string            `json:"name"`
		Description string            `json:"description"`
		Enabled     *bool             `json:"enabled"`
		RootScopeID string            `json:"root_scope_id"`
		Boundary    []string          `json:"boundary"`
		Auth        json.RawMessage   `json:"auth_policy"`
		Session     json.RawMessage   `json:"session_policy"`
		Metadata    map[string]string `json:"metadata"`
		CreateRoot  *scopeInput       `json:"create_root_scope"`
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	if in.Metadata != nil {
		return nil, domain.ErrInvalid
	}
	if (len(in.Auth) > 0 || len(in.Session) > 0) &&
		(!enabled(c.cfg.Features.AllowAuthPolicy) || !enabled(c.cfg.Features.AllowAuthPolicyWrite)) {
		return nil, iam.ErrForbidden
	}
	spec := id.RealmSpec{
		ID:          in.ID,
		Name:        in.Name,
		Description: in.Description,
		Enabled:     in.Enabled,
		RootScopeID: in.RootScopeID,
		Boundary:    in.Boundary,
	}
	if len(in.Auth) > 0 {
		var auth id.AuthPolicy
		if err := jsonx.DecodeBytes(in.Auth, 128<<10, &auth, strict); err != nil {
			return nil, domain.ErrInvalid
		}
		spec.AuthPolicy = &auth
	}
	if len(in.Session) > 0 {
		var sess id.SessionPolicy
		if err := jsonx.DecodeBytes(in.Session, 128<<10, &sess, strict); err != nil {
			return nil, domain.ErrInvalid
		}
		spec.SessionPolicy = &sess
	}
	if in.CreateRoot != nil {
		if spec.RootScopeID != "" {
			return nil, domain.ErrInvalid
		}
		n, err := c.newScope(*in.CreateRoot)
		if err != nil {
			return nil, err
		}
		spec.RootScopeID = n.ID
	}
	if spec.RootScopeID == "" {
		spec.RootScopeID = authz.RootScopeID
	}
	rm, err := c.rt.Realms.CreateRealmOnTx(c.ctx, c.tx, spec)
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
		Name        *string         `json:"name"`
		Description *string         `json:"description"`
		Enabled     *bool           `json:"enabled"`
		Root        *string         `json:"root_scope_id"`
		Boundary    []string        `json:"boundary"`
		Auth        json.RawMessage `json:"auth_policy"`
		Session     json.RawMessage `json:"session_policy"`
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	if (len(in.Auth) > 0 || len(in.Session) > 0) &&
		(!enabled(c.cfg.Features.AllowAuthPolicy) || !enabled(c.cfg.Features.AllowAuthPolicyWrite)) {
		return nil, iam.ErrForbidden
	}
	if len(in.Auth) > 0 {
		if err := jsonx.DecodeBytes(in.Auth, 128<<10, &rm.AuthPolicy, strict); err != nil {
			return nil, domain.ErrInvalid
		}
	}
	if len(in.Session) > 0 {
		if err := jsonx.DecodeBytes(in.Session, 128<<10, &rm.SessionPolicy, strict); err != nil {
			return nil, domain.ErrInvalid
		}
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
