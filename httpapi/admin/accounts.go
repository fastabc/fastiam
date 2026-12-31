package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/cryptox"
)

const RevokeAccessAction = "iam:account.revoke_access"

type accountView struct {
	ID          string             `json:"id"`
	Email       string             `json:"email"`
	Username    string             `json:"username,omitempty"`
	DisplayName string             `json:"display_name"`
	Kind        id.AccountKind     `json:"kind"`
	State       id.AdminState      `json:"admin_state"`
	Status      id.EffectiveStatus `json:"effective_status"`
	MFA         bool               `json:"mfa_enabled"`
	LockedUntil *time.Time         `json:"locked_until,omitempty"`
	Attributes  map[string]string  `json:"attributes,omitempty"`
	CreatedAt   time.Time          `json:"created_at"`
	LastLoginAt *time.Time         `json:"last_login_at,omitempty"`
}

type createInvitationOption struct {
	Enabled        bool
	ExpiresInHours int
}

func (o *createInvitationOption) UnmarshalJSON(data []byte) error {
	var b bool
	if err := json.Unmarshal(data, &b); err == nil {
		o.Enabled = b
		return nil
	}
	var obj struct {
		ExpiresInHours int `json:"expires_in_hours"`
	}
	if err := json.Unmarshal(data, &obj); err != nil {
		return domain.ErrInvalid
	}
	if obj.ExpiresInHours < 0 || obj.ExpiresInHours > 720 {
		return invalidField("create_invitation", "expires_in_hours must be between 0 and 720")
	}
	o.Enabled = true
	o.ExpiresInHours = obj.ExpiresInHours
	return nil
}

type createAccountResponse struct {
	accountView
	Invitation *id.Invitation `json:"invitation,omitempty"`
	InviteURL  string         `json:"invite_url,omitempty"`
}

func (c *request) accountView(a id.Account) (accountView, error) {
	v := id.EvaluateAccountAvailability(a, c.now)
	out := accountView{
		ID: a.ID, Email: a.Email, Username: a.Username, DisplayName: a.DisplayName, Kind: a.Kind,
		State: v.AdminState, Status: v.EffectiveStatus, LockedUntil: a.LockedUntil,
		Attributes: a.Attributes, CreatedAt: a.CreatedAt, LastLoginAt: a.LastLoginAt,
	}
	var err error
	out.MFA, err = accountMFAEnabled(c.ctx, c.tx, c.realm.ID, a.ID)
	return out, err
}

func accountMFAEnabled(ctx context.Context, tx store.Store, realmID, accountID string) (bool, error) {
	creds, err := tx.ListCredentials(ctx, realmID, accountID, id.CredentialTypeTOTP)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(creds, func(cred id.Credential) bool {
		return cred.RevokedAt == nil && cred.SecretHash != ""
	}), nil
}

var usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)

func validateAccount(a id.Account) error {
	if a.DisplayName == "" || len(a.DisplayName) > 255 {
		return invalidField("display_name", "display_name must be 1..255 characters")
	}
	if a.Username != "" && !usernamePattern.MatchString(a.Username) {
		return invalidField("username", "invalid username format")
	}
	if !a.Kind.Valid() {
		return invalidField("kind", "invalid account kind")
	}
	if !a.AdminState.Valid() {
		return invalidField("admin_state", "invalid admin_state")
	}
	return nil
}

func (c *request) createAccount() (any, error) {
	var in struct {
		Email            string                  `json:"email"`
		Username         string                  `json:"username"`
		DisplayName      string                  `json:"display_name"`
		Kind             id.AccountKind          `json:"kind"`
		Groups           []string                `json:"group_ids"`
		Role             string                  `json:"role_id"`
		Roles            []string                `json:"role_ids"`
		Scope            string                  `json:"scope_id"`
		Password         string                  `json:"password"`
		CreateInvitation *createInvitationOption `json:"create_invitation"`
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	addr, err := mail.ParseAddress(in.Email)
	if err != nil || addr.Address != in.Email || len(in.Email) > 254 {
		return nil, invalidField("email", "invalid email address")
	}
	if in.Kind == "" {
		in.Kind = id.AccountKindHuman
	}
	username := strings.ToLower(strings.TrimSpace(in.Username))
	if _, err := c.tx.GetAccountByEmail(c.ctx, c.realm.ID, in.Email); err == nil {
		return nil, errDuplicateEmail
	} else if !errors.Is(err, domain.ErrNotFound) {
		return nil, err
	}
	if username != "" {
		if _, err := c.tx.GetAccountByUsername(c.ctx, c.realm.ID, username); err == nil {
			return nil, errDuplicateUsername
		} else if !errors.Is(err, domain.ErrNotFound) {
			return nil, err
		}
	}
	key, err := cryptox.RandomID("acc")
	if err != nil {
		return nil, err
	}
	a := id.Account{
		ID: key, RealmID: c.realm.ID, Email: in.Email, Username: username,
		DisplayName: strings.TrimSpace(in.DisplayName), Kind: in.Kind,
		AdminState: id.AccountAdminEnabled, CreatedAt: c.now, UpdatedAt: c.now,
	}
	if err := validateAccount(a); err != nil {
		return nil, err
	}
	if in.Scope == "" {
		in.Scope = c.realm.RootScopeID
	}
	if err := c.at(in.Scope); err != nil {
		return nil, err
	}
	if len(in.Groups) > 0 && !enabled(c.cfg.Features.AllowGroups) {
		return nil, iam.ErrForbidden
	}
	for _, gid := range in.Groups {
		if _, err := c.editGroup(gid, true); err != nil {
			return nil, err
		}
	}
	roleIDs := make([]string, 0, len(in.Roles)+1)
	if strings.TrimSpace(in.Role) != "" {
		roleIDs = append(roleIDs, in.Role)
	}
	roleIDs = append(roleIDs, in.Roles...)
	roleIDs = dedupeNonEmpty(roleIDs)
	if len(roleIDs) > 0 {
		if err := c.require("iam:bindings.write", in.Scope); err != nil {
			return nil, err
		}
	}
	wantInvite := in.CreateInvitation != nil && in.CreateInvitation.Enabled
	if wantInvite {
		if !enabled(c.cfg.Features.AllowInvitations) {
			return nil, iam.ErrForbidden
		}
		if a.Kind != id.AccountKindHuman {
			return nil, invalidField("create_invitation", "invitations require human accounts")
		}
		if err := c.require("iam:invitations.write", in.Scope); err != nil {
			return nil, err
		}
	}
	var pwHash string
	if in.Password != "" {
		if err := c.rt.Identity.ValidateRealmPassword(c.realm, in.Password); err != nil {
			return nil, err
		}
		pwHash, err = c.rt.Identity.Hasher().Hash(in.Password)
		if err != nil {
			return nil, err
		}
	}
	if err := c.tx.CreateAccount(c.ctx, a); err != nil {
		return nil, err
	}
	if pwHash != "" {
		if err := c.rt.Identity.SetPasswordHashOnTx(c.ctx, c.tx, c.realm.ID, key, pwHash); err != nil {
			return nil, err
		}
	}
	for _, gid := range dedupeNonEmpty(in.Groups) {
		if err := c.tx.AddGroupMember(c.ctx, c.realm.ID, gid, key); err != nil {
			return nil, err
		}
	}
	for _, rid := range roleIDs {
		bid, err := cryptox.RandomID("bnd")
		if err != nil {
			return nil, err
		}
		b := authz.PolicyBinding{
			ID: bid, ScopeID: in.Scope, RealmID: c.realm.ID, RoleID: rid,
			SubjectType: authz.SubjectTypeAccount, SubjectID: key, Inheritable: true, CreatedAt: c.now,
		}
		if err := c.rt.Policy.ValidateBindingWrite(c.ctx, c.tx, c.actor, b); err != nil {
			return nil, err
		}
		if err := c.tx.CreateBinding(c.ctx, b); err != nil {
			return nil, err
		}
	}
	var invPtr *id.Invitation
	var inviteURL string
	if wantInvite {
		ttl := time.Duration(in.CreateInvitation.ExpiresInHours) * time.Hour
		inv, proof, err := c.invitations.CreateOnTx(c.ctx, c.tx, c.actor, id.InvitationSpec{
			RealmID: c.realm.ID, ScopeID: in.Scope, AccountID: key, MaxUses: 1, TTL: ttl,
		})
		if err != nil {
			return nil, err
		}
		invPtr = &inv
		inviteURL = "/register#invite_token=" + url.QueryEscape(proof)
	}
	c.event.ResourceID = key
	view, err := c.accountView(a)
	if err != nil {
		return nil, err
	}
	return createAccountResponse{
		accountView: view,
		Invitation:  invPtr,
		InviteURL:   inviteURL,
	}, nil
}

func (c *request) lastAdmin(exclude, binding string) error {
	if !c.realm.System {
		return nil
	}
	return iam.CheckLastSystemAdminAt(c.ctx, c.tx, exclude, binding, "", "", c.now)
}

func (c *request) updateAccount() (any, error) {
	var in struct {
		DisplayName *string           `json:"display_name"`
		Username    *string           `json:"username"`
		State       *id.AdminState    `json:"admin_state"`
		Attributes  map[string]string `json:"attributes"`
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	a, err := c.tx.GetAccount(c.ctx, c.realm.ID, c.id)
	if err != nil {
		return nil, err
	}
	if in.DisplayName != nil {
		a.DisplayName = strings.TrimSpace(*in.DisplayName)
	}
	if in.Username != nil {
		nextUser := strings.ToLower(strings.TrimSpace(*in.Username))
		if nextUser != "" && nextUser != a.Username {
			if existing, err := c.tx.GetAccountByUsername(c.ctx, c.realm.ID, nextUser); err == nil && existing.ID != a.ID {
				return nil, errDuplicateUsername
			} else if err != nil && !errors.Is(err, domain.ErrNotFound) {
				return nil, err
			}
		}
		a.Username = nextUser
	}
	if in.Attributes != nil {
		// Attributes participate in ABAC decisions and can activate the
		// account's conditional assignments.
		if err := c.require("iam:bindings.write", c.realm.RootScopeID); err != nil {
			return nil, err
		}
		if err := c.controlAccount(a.ID); err != nil {
			return nil, err
		}
		a.Attributes = in.Attributes
	}
	if in.State != nil {
		a.AdminState = *in.State
		if a.AdminState != id.AccountAdminEnabled {
			if err := c.lastAdmin(a.ID, ""); err != nil {
				return nil, err
			}
			if err := c.tx.RevokeAllAccountSessions(c.ctx, c.realm.ID, a.ID); err != nil {
				return nil, err
			}
		}
	}
	if err := validateAccount(a); err != nil {
		return nil, err
	}
	a.UpdatedAt = c.now
	if err := c.tx.UpdateAccount(c.ctx, a); err != nil {
		return nil, err
	}
	return c.accountView(a)
}

func (c *request) unlockAccount() (any, error) {
	a, err := c.rt.Identity.UnlockAccountOnTx(c.ctx, c.tx, c.realm.ID, c.id)
	if err != nil {
		return nil, err
	}
	return c.accountView(a)
}

// controlAccount guards operations that hand the actor control over an
// account's credentials or policy attributes. Controlling an account
// delegates every assignment it holds directly or through its groups, so the
// actor must be able to create each of them.
func (c *request) controlAccount(accountID string) error {
	if err := c.delegate(authz.SubjectTypeAccount, accountID); err != nil {
		return err
	}
	groups, err := c.tx.ListGroups(c.ctx, store.GroupFilter{RealmID: c.realm.ID})
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, g := range groups {
		if !slices.Contains(g.MemberIDs, accountID) {
			continue
		}
		if err := c.walkParents(g, func(group id.Group) error {
			if seen[group.ID] {
				return nil
			}
			seen[group.ID] = true
			return c.delegate(authz.SubjectTypeGroup, group.ID)
		}); err != nil {
			return err
		}
	}
	return nil
}

func (c *request) resetAccountPassword() (any, error) {
	if err := c.controlAccount(c.id); err != nil {
		return nil, err
	}
	raw, _, err := c.rt.Identity.CreatePasswordResetOnTx(c.ctx, c.tx, c.realm.ID, c.id)
	if err != nil {
		return nil, err
	}
	return map[string]string{"reset_url": "/reset-password#token=" + url.QueryEscape(raw)}, nil
}

func (c *request) resetAccountMFA() (any, error) {
	if _, err := c.tx.GetAccount(c.ctx, c.realm.ID, c.id); err != nil {
		return nil, err
	}
	if err := c.controlAccount(c.id); err != nil {
		return nil, err
	}
	for _, kind := range []id.CredentialType{id.CredentialTypeTOTP, id.CredentialTypeTOTPRecovery} {
		creds, err := c.tx.ListCredentials(c.ctx, c.realm.ID, c.id, kind)
		if err != nil {
			return nil, err
		}
		for _, cred := range creds {
			if err := c.tx.DeleteCredential(c.ctx, c.realm.ID, cred.ID); err != nil {
				return nil, err
			}
		}
	}
	return nil, c.tx.RevokeAllAccountSessions(c.ctx, c.realm.ID, c.id)
}

func (c *request) revokeAccountPreview() (any, error) {
	a, err := c.tx.GetAccount(c.ctx, c.realm.ID, c.id)
	if err != nil {
		return nil, err
	}
	guard := c.lastAdmin(c.id, "")
	if guard != nil && !errors.Is(guard, iam.ErrLastSystemAdmin) {
		return nil, guard
	}
	sessions, err := c.activeSessions(c.id)
	if err != nil {
		return nil, err
	}
	creds, err := c.tx.ListCredentials(c.ctx, c.realm.ID, c.id, "")
	if err != nil {
		return nil, err
	}
	pats, keys, pending := 0, 0, 0
	for _, v := range creds {
		if v.RevokedAt != nil || v.ExpiresAt != nil && !c.now.Before(*v.ExpiresAt) {
			continue
		}
		switch v.Type {
		case id.CredentialTypePAT:
			pats++
		case id.CredentialTypeServiceKey:
			keys++
		}
	}
	f := store.InvitationFilter{RealmID: c.realm.ID, Status: id.InvitationPending, Limit: 200}
	for {
		page, err := c.tx.PageInvitations(c.ctx, f, c.now)
		if err != nil {
			return nil, err
		}
		for _, inv := range page.Items {
			if inv.AccountID == a.ID || inv.AccountID == "" && a.Email != "" && strings.EqualFold(inv.Email, a.Email) {
				pending++
			}
		}
		f.Offset += len(page.Items)
		if len(page.Items) == 0 || f.Offset >= page.Total {
			break
		}
	}
	return map[string]any{"active_sessions": len(sessions), "active_pats": pats, "active_service_keys": keys, "pending_invitations": pending, "is_last_admin": guard != nil}, nil
}

func (c *request) revokeAccountAccess() (any, error) {
	if err := c.stepUp(RevokeAccessAction); err != nil {
		return nil, err
	}
	a, err := c.tx.GetAccount(c.ctx, c.realm.ID, c.id)
	if err != nil {
		return nil, err
	}
	if err := c.lastAdmin(a.ID, ""); err != nil {
		return nil, err
	}
	a.AdminState = id.AccountAdminLockedPermanent
	a.LockedUntil = nil
	a.UpdatedAt = c.now
	if err := c.tx.UpdateAccount(c.ctx, a); err != nil {
		return nil, err
	}
	if err := c.tx.RevokeAllAccountSessions(c.ctx, c.realm.ID, c.id); err != nil {
		return nil, err
	}
	creds, err := c.tx.ListCredentials(c.ctx, c.realm.ID, c.id, "")
	if err != nil {
		return nil, err
	}
	for _, v := range creds {
		if v.RevokedAt == nil && (v.Type == id.CredentialTypePAT || v.Type == id.CredentialTypeServiceKey) {
			if err := c.tx.RevokeCredential(c.ctx, c.realm.ID, v.ID); err != nil {
				return nil, err
			}
		}
	}
	if _, err := c.tx.RevokeAccountAuthTokens(c.ctx, c.realm.ID, c.id); err != nil {
		return nil, err
	}
	if err := c.tx.DeletePasswordResets(c.ctx, c.realm.ID, c.id); err != nil {
		return nil, err
	}
	_, err = c.tx.RevokePendingAccountInvitations(c.ctx, c.realm.ID, c.id, a.Email, c.now)
	return nil, err
}
