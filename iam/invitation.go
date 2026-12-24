package iam

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/cryptox"
)

var invitationIDPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,127}$`)

// InvitationAuthorizer is an optional callback invoked inside the storage transaction both
// at invitation creation/revocation and again at consumption to enforce RBAC/anti-escalation policy.
type InvitationAuthorizer func(ctx context.Context, tx storage.Store, actor domainid.Principal, realmID, scopeID, roleID string) error

// InvitationRegisterInput carries new-account registration details for redeeming a registration invitation.
// Attributes is intentionally omitted so external callers cannot inject subject.* ABAC claims.
type InvitationRegisterInput struct {
	Token       string `json:"token"`
	Email       string `json:"email"`
	Username    string `json:"username,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	Password    string `json:"password"`
}

// InvitationRegisterResult combines the authenticated session with the optional granted binding.
type InvitationRegisterResult struct {
	SessionResult
	Binding *authz.PolicyBinding `json:"binding,omitempty"`
}

// InvitationService manages Realm- and Scope-bound invitations with atomic CAS consumption
// and cryptographic role-chain digest verification.
type InvitationService struct {
	auth       *AuthService
	authorizer InvitationAuthorizer
}

// NewInvitationService creates an InvitationService backed by auth.
func NewInvitationService(auth *AuthService) *InvitationService {
	return &InvitationService{auth: auth}
}

// WithAuthorizer returns a copy of InvitationService with an RBAC/anti-escalation authorizer hook.
func (s *InvitationService) WithAuthorizer(fn InvitationAuthorizer) *InvitationService {
	cp := *s
	cp.authorizer = fn
	return &cp
}

func (s *InvitationService) invitationTokenPrefix(realmID string) string {
	return s.auth.tokenPolicy.InvitePrefix(realmID)
}
func (s *InvitationService) invitationTokenDomain(realmID string) string {
	return s.auth.tokenPolicy.InviteDomain(realmID)
}

// Create validates and issues a new Realm- and Scope-bound invitation, returning the public
// invitation metadata and the one-time plaintext proof.
func (s *InvitationService) Create(ctx context.Context, in domainid.InvitationSpec) (domainid.Invitation, string, error) {
	if err := normalizeInvitationInput(&in); err != nil {
		return domainid.Invitation{}, "", err
	}
	return s.issue(ctx, in, "", "", requestInvitationActor)
}

// CreateWithSystemSession authorizes the current System platform session at
// the issuance transaction, reusing invitation scope and anti-escalation checks.
func (s *InvitationService) CreateWithSystemSession(ctx context.Context, rawSession string, in domainid.InvitationSpec) (domainid.Invitation, string, error) {
	if s.authorizer == nil {
		return domainid.Invitation{}, "", ErrForbidden
	}
	if err := normalizeInvitationInput(&in); err != nil {
		return domainid.Invitation{}, "", err
	}
	return s.issue(ctx, in, "", "", func(ctx context.Context, tx storage.Store) (domainid.Principal, error) {
		return s.auth.AuthenticateBoundSessionOnTx(ctx, tx, domainid.SystemRealmID, rawSession)
	})
}

type invitationActorSource func(context.Context, storage.Store) (domainid.Principal, error)

func requestInvitationActor(ctx context.Context, _ storage.Store) (domainid.Principal, error) {
	return requireHumanSessionPrincipal(ctx)
}

// Reissue atomically revokes a pending invitation and creates a successor carrying only its unspent uses.
func (s *InvitationService) Reissue(ctx context.Context, realmID, id string) (domainid.Invitation, string, error) {
	realmID = strings.TrimSpace(realmID)
	id = strings.TrimSpace(id)
	if !realmIDPattern.MatchString(realmID) || !invitationIDPattern.MatchString(id) {
		return domainid.Invitation{}, "", ErrInvalidInvitation
	}
	return s.issue(ctx, domainid.InvitationSpec{RealmID: realmID}, realmID, id, requestInvitationActor)
}

func (s *InvitationService) issue(ctx context.Context, in domainid.InvitationSpec, priorRealmID, priorID string, actorFrom invitationActorSource) (domainid.Invitation, string, error) {
	id, err := cryptox.RandomID("inv")
	if err != nil {
		return domainid.Invitation{}, "", err
	}

	var (
		inv       domainid.Invitation
		proof     string
	)
	_, err = s.auth.withAuditPolicyTx(ctx, func(tx storage.Store) error {
		actor, err := actorFrom(ctx, tx)
		if err != nil {
			return err
		}
		now := s.auth.now().UTC()
		meta := domain.RequestMetaFrom(ctx)
		action := domainaudit.ActionInvitationCreate
		var before any

		if priorID != "" {
			prior, err := tx.GetInvitation(ctx, priorRealmID, priorID)
			if errors.Is(err, domain.ErrNotFound) {
				return ErrInvitationUnavailable
			}
			if err != nil {
				return err
			}
			if prior.StatusAt(now) != domainid.InvitationPending || prior.UsedCount >= prior.MaxUses {
				return ErrInvitationUnavailable
			}
			in = domainid.InvitationSpec{
				RealmID:   prior.RealmID,
				ScopeID:   prior.ScopeID,
				Email:     prior.Email,
				AccountID: prior.AccountID,
				RoleID:    prior.RoleID,
				MaxUses:   prior.MaxUses - prior.UsedCount,
				TTL:       prior.ExpiresAt.Sub(prior.IssuedAt),
			}
			if err := normalizeInvitationInput(&in); err != nil {
				return err
			}
			if err := tx.RevokeInvitation(ctx, prior, now); err != nil {
				if errors.Is(err, domain.ErrNotFound) {
					return ErrInvitationUnavailable
				}
				return err
			}
			action = domainaudit.ActionInvitationReissue
			before = publicInvitation(prior)
		}

		rm, err := tx.GetRealm(ctx, in.RealmID)
		if errors.Is(err, domain.ErrNotFound) {
			return ErrRealmNotFound
		}
		if err != nil {
			return err
		}
		if !rm.Enabled {
			return ErrRealmDisabled
		}
		if in.AccountID == "" && !rm.AuthPolicy.PasswordLoginEnabled {
			return ErrLocalPasswordDisabled
		}

		roleDigest, err := s.validateAuthorityAndTargets(ctx, tx, actor, rm, in.ScopeID, in.RoleID)
		if err != nil {
			return err
		}

		if in.AccountID != "" {
			if err := s.checkExistingRecipient(ctx, tx, rm.ID, actor.AccountID, in.AccountID, now); err != nil {
				return err
			}
			page, err := tx.PageInvitations(ctx, storage.InvitationFilter{
				RealmID:   rm.ID,
				ScopeID:   in.ScopeID,
				AccountID: in.AccountID,
				Status:    domainid.InvitationPending,
				Limit:     1,
			}, now)
			if err != nil {
				return err
			}
			if page.Total != 0 {
				return domain.ErrConflict
			}
		}

		rawProof, digest, err := s.auth.tokens.Issue(s.invitationTokenPrefix(rm.ID), s.invitationTokenDomain(rm.ID))
		if err != nil {
			return err
		}
		proof = rawProof
		inv = domainid.Invitation{
			ID:         id,
			RealmID:    rm.ID,
			ScopeID:    in.ScopeID,
			Email:      in.Email,
			AccountID:  in.AccountID,
			RoleID:     in.RoleID,
			RoleDigest: roleDigest,
			TokenHash:  digest,
			InvitedBy:  actor.AccountID,
			MaxUses:    in.MaxUses,
			UsedCount:  0,
			Status:     domainid.InvitationPending,
			IssuedAt:   now,
			ExpiresAt:  now.Add(in.TTL),
		}
		if err := tx.CreateInvitation(ctx, inv); err != nil {
			return err
		}
		return s.auth.audit.RecordOnTx(ctx, tx, domainaudit.Input{
			RealmID:      rm.ID,
			ActorID:      actor.AccountID,
			IP:           meta.IP,
			RequestID:    meta.RequestID,
			ScopeID:      inv.ScopeID,
			ResourceType: "invitation",
			ResourceID:   inv.ID,
			Action:       action,
			Target:       inv.ID,
			Result:       domainaudit.OutcomeSuccess,
			Before:       before,
			After:        publicInvitation(inv),
			OccurredAt:   now,
		})
	})
	if err != nil {
		return domainid.Invitation{}, "", err
	}
	return publicInvitation(inv), proof, nil
}

// Revoke atomically cancels a pending invitation inside WithPolicyTx.
func (s *InvitationService) Revoke(ctx context.Context, realmID, id string) error {
	actor, err := requireHumanSessionPrincipal(ctx)
	if err != nil {
		return err
	}
	realmID = strings.TrimSpace(realmID)
	id = strings.TrimSpace(id)
	if !realmIDPattern.MatchString(realmID) || !invitationIDPattern.MatchString(id) {
		return ErrInvalidInvitation
	}
	_, err = s.auth.withAuditPolicyTx(ctx, func(tx storage.Store) error {
		rm, err := tx.GetRealm(ctx, realmID)
		if errors.Is(err, domain.ErrNotFound) {
			return ErrRealmNotFound
		}
		if err != nil {
			return err
		}
		inv, err := tx.GetInvitation(ctx, rm.ID, id)
		if errors.Is(err, domain.ErrNotFound) {
			return ErrInvitationUnavailable
		}
		if err != nil {
			return err
		}
		if _, err := s.validateAuthorityAndTargets(ctx, tx, actor, rm, inv.ScopeID, ""); err != nil {
			return err
		}
		now := s.auth.now().UTC()
		if inv.StatusAt(now) != domainid.InvitationPending {
			return ErrInvitationUnavailable
		}
		if err := tx.RevokeInvitation(ctx, inv, now); err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return ErrInvitationUnavailable
			}
			return err
		}
		before := publicInvitation(inv)
		inv.Status = domainid.InvitationRevoked
		inv.RevokedAt = &now
		meta := domain.RequestMetaFrom(ctx)
		return s.auth.audit.RecordOnTx(ctx, tx, domainaudit.Input{
			RealmID:      rm.ID,
			ActorID:      actor.AccountID,
			IP:           meta.IP,
			RequestID:    meta.RequestID,
			ScopeID:      inv.ScopeID,
			ResourceType: "invitation",
			ResourceID:   inv.ID,
			Action:       domainaudit.ActionInvitationRevoke,
			Target:       inv.ID,
			Result:       domainaudit.OutcomeSuccess,
			Before:       before,
			After:        publicInvitation(inv),
			OccurredAt:   now,
		})
	})
	return err
}

// List returns paginated invitations for a Realm.
func (s *InvitationService) List(ctx context.Context, filter storage.InvitationFilter) (domain.Page[domainid.Invitation], error) {
	if _, err := requireHumanSessionPrincipal(ctx); err != nil {
		return domain.Page[domainid.Invitation]{}, err
	}
	filter.RealmID = strings.TrimSpace(filter.RealmID)
	if !realmIDPattern.MatchString(filter.RealmID) {
		return domain.Page[domainid.Invitation]{}, ErrInvalidInvitation
	}
	filter.Limit, filter.Offset = normalizePage(filter.Limit, filter.Offset, 50, 200)
	switch filter.Status {
	case "", domainid.InvitationPending, domainid.InvitationAccepted, domainid.InvitationRevoked, domainid.InvitationExpired:
	default:
		return domain.Page[domainid.Invitation]{}, ErrInvalidInvitation
	}
	var page domain.Page[domainid.Invitation]
	err := s.auth.store.WithSnapshot(ctx, func(tx storage.Store) error {
		p, err := tx.PageInvitations(ctx, filter, s.auth.now().UTC())
		if err != nil {
			return err
		}
		for i := range p.Items {
			p.Items[i] = publicInvitation(p.Items[i])
		}
		page = p
		return nil
	})
	return page, err
}

// Register creates a brand-new account by redeeming a registration invitation proof inside WithPolicyTx.
// Matching an email constrains the proof; it can never authenticate into an existing account.
func (s *InvitationService) Register(ctx context.Context, realmID string, in InvitationRegisterInput, meta domain.RequestMeta) (InvitationRegisterResult, error) {
	rm, err := s.auth.realms.Get(ctx, realmID)
	if err != nil {
		return InvitationRegisterResult{}, err
	}
	if !rm.Enabled {
		return InvitationRegisterResult{}, ErrRealmDisabled
	}
	if !rm.AuthPolicy.PasswordLoginEnabled {
		return InvitationRegisterResult{}, ErrLocalPasswordDisabled
	}
	// Cheap pre-flight check before expensive password hashing: also resolves bound email
	// when the caller omits email on an email-bound invitation.
	rawEmail := strings.TrimSpace(in.Email)
	preInv, err := s.lookupPendingInvitation(ctx, s.auth.store, rm.ID, in.Token, "", rawEmail)
	if err != nil {
		return InvitationRegisterResult{}, err
	}
	if rawEmail == "" {
		rawEmail = preInv.Email
	}
	email, err := normalizeEmail(rawEmail)
	if err != nil {
		return InvitationRegisterResult{}, ErrInvalidInvitation
	}
	username := ""
	if rawUser := strings.ToLower(strings.TrimSpace(in.Username)); rawUser != "" && rm.AuthPolicy.AllowProfileUsername {
		if !usernamePattern.MatchString(rawUser) {
			return InvitationRegisterResult{}, ErrInvalidInvitation
		}
		username = rawUser
	}
	displayName := strings.TrimSpace(in.DisplayName)
	if displayName == "" {
		displayName, _, _ = strings.Cut(email, "@")
	}
	if len(displayName) > 255 {
		return InvitationRegisterResult{}, ErrInvalidInvitation
	}
	if err := s.auth.validateRealmPassword(rm, in.Password); err != nil {
		return InvitationRegisterResult{}, err
	}

	pwHash, err := s.auth.hasher.Hash(in.Password)
	if err != nil {
		return InvitationRegisterResult{}, err
	}

	accID, err := cryptox.RandomID("acc")
	if err != nil {
		return InvitationRegisterResult{}, err
	}
	now := s.auth.now().UTC()
	var (
		acc         domainid.Account
		commitRealm domainid.Realm
		binding     *authz.PolicyBinding
	)
	_, err = s.auth.withAuditPolicyTx(ctx, func(tx storage.Store) error {
		latestRealm, err := tx.GetRealm(ctx, rm.ID)
		if err != nil {
			return err
		}
		if !latestRealm.Enabled {
			return ErrRealmDisabled
		}
		if !latestRealm.AuthPolicy.PasswordLoginEnabled {
			return ErrLocalPasswordDisabled
		}
		commitRealm = latestRealm
		txRawEmail := strings.TrimSpace(in.Email)
		inv, err := s.lookupPendingInvitation(ctx, tx, latestRealm.ID, in.Token, "", txRawEmail)
		if err != nil {
			return err
		}
		if txRawEmail == "" {
			txRawEmail = inv.Email
		}
		txEmail, err := normalizeEmail(txRawEmail)
		if err != nil {
			return ErrInvalidInvitation
		}
		txDisplayName := displayName
		if strings.TrimSpace(in.DisplayName) == "" {
			txDisplayName, _, _ = strings.Cut(txEmail, "@")
		}
		if _, err := tx.GetAccountByEmail(ctx, latestRealm.ID, txEmail); err == nil {
			return domain.ErrConflict
		} else if !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		acc = domainid.Account{
			ID:          accID,
			RealmID:     latestRealm.ID,
			Kind:        domainid.AccountKindHuman,
			Username:    username,
			Email:       txEmail,
			DisplayName: txDisplayName,
			AdminState:  domainid.AccountAdminEnabled,
			Attributes:  nil,
			CreatedAt:   now,
		}
		if err := tx.CreateAccount(ctx, acc); err != nil {
			return err
		}
		if err := upsertPasswordCredentialOnTx(ctx, tx, latestRealm.ID, acc.ID, pwHash, now); err != nil {
			return err
		}
		bnd, err := s.consumeInvitationOnTx(ctx, tx, latestRealm, inv, acc.ID, domainaudit.ActionAuthRegisterByInvite, meta, now)
		if err != nil {
			return err
		}
		binding = bnd
		return nil
	})
	if err != nil {
		return InvitationRegisterResult{}, err
	}
	authRes, err := s.auth.issueSessionTx(ctx, commitRealm, acc, pwHash, "", "", meta.IP, meta.UserAgent, "invitation", meta.HTTPS, now)
	if err != nil {
		return InvitationRegisterResult{}, err
	}
	return InvitationRegisterResult{
		SessionResult: authRes,
		Binding:       binding,
	}, nil
}

// Accept redeems an invitation for an already-authenticated human session inside WithPolicyTx.
func (s *InvitationService) Accept(ctx context.Context, proof string) (*authz.PolicyBinding, error) {
	actor, err := requireHumanSessionPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	meta := domain.RequestMetaFrom(ctx)
	now := s.auth.now().UTC()
	var binding *authz.PolicyBinding

	_, err = s.auth.withAuditPolicyTx(ctx, func(tx storage.Store) error {
		rm, err := tx.GetRealm(ctx, actor.RealmID)
		if errors.Is(err, domain.ErrNotFound) {
			return ErrRealmNotFound
		}
		if err != nil {
			return err
		}
		if !rm.Enabled {
			return ErrRealmDisabled
		}
		acc, err := tx.GetAccount(ctx, rm.ID, actor.AccountID)
		if err != nil || accountAvailable(acc, now) != nil || acc.Kind != domainid.AccountKindHuman {
			return ErrUnauthorized
		}
		inv, err := s.lookupPendingInvitation(ctx, tx, rm.ID, proof, actor.AccountID, acc.Email)
		if err != nil {
			return err
		}
		if inv.InvitedBy == actor.AccountID {
			return ErrForbidden
		}
		bnd, err := s.consumeInvitationOnTx(ctx, tx, rm, inv, actor.AccountID, domainaudit.ActionInvitationAccept, meta, now)
		if err != nil {
			return err
		}
		binding = bnd
		return nil
	})
	if err != nil {
		return nil, err
	}
	return binding, nil
}

func (s *InvitationService) lookupPendingInvitation(ctx context.Context, st storage.InvitationStore, realmID, proof, accountID, email string) (domainid.Invitation, error) {
	digest, err := s.auth.tokens.Hash(s.invitationTokenPrefix(realmID), s.invitationTokenDomain(realmID), strings.TrimSpace(proof))
	if err != nil {
		return domainid.Invitation{}, ErrInvitationUnavailable
	}
	inv, err := st.GetInvitationByTokenHash(ctx, digest)
	if errors.Is(err, domain.ErrNotFound) {
		return domainid.Invitation{}, ErrInvitationUnavailable
	}
	if err != nil {
		return domainid.Invitation{}, err
	}
	now := s.auth.now().UTC()
	if inv.RealmID != realmID ||
		inv.TokenHash != digest ||
		inv.StatusAt(now) != domainid.InvitationPending ||
		inv.RevokedAt != nil ||
		inv.UsedCount < 0 ||
		inv.UsedCount >= inv.MaxUses {
		return domainid.Invitation{}, ErrInvitationUnavailable
	}
	// Targeted existing-account invitations can ONLY be accepted by that exact accountID.
	if inv.AccountID != "" {
		if inv.AccountID != accountID {
			return domainid.Invitation{}, ErrInvitationUnavailable
		}
	} else if accountID != "" && inv.Email != "" && !strings.EqualFold(inv.Email, email) {
		return domainid.Invitation{}, ErrInvitationUnavailable
	} else if accountID == "" && inv.Email != "" && email != "" && !strings.EqualFold(inv.Email, email) {
		return domainid.Invitation{}, ErrInvitationUnavailable
	}
	return inv, nil
}

func (s *InvitationService) consumeInvitationOnTx(
	ctx context.Context,
	tx storage.Store,
	rm domainid.Realm,
	inv domainid.Invitation,
	accountID string,
	action string,
	meta domain.RequestMeta,
	now time.Time,
) (*authz.PolicyBinding, error) {
	// Re-verify the inviter's authority and role digest at consumption time so mutated roles
	// or revoked inviters cannot silently escalate privileges.
	inviterPrincipal := domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: inv.InvitedBy}
	if inviterAcc, err := tx.GetAccountByID(ctx, inv.InvitedBy); err == nil {
		inviterPrincipal.RealmID = inviterAcc.RealmID
	}
	currentDigest, err := s.validateAuthorityAndTargets(ctx, tx, inviterPrincipal, rm, inv.ScopeID, inv.RoleID)
	if err != nil {
		return nil, ErrInvitationUnavailable
	}
	if currentDigest != inv.RoleDigest {
		return nil, ErrInvitationUnavailable
	}

	if err := tx.ConsumeInvitation(ctx, inv, now); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, ErrInvitationUnavailable
		}
		return nil, err
	}

	var binding *authz.PolicyBinding
	if inv.RoleID != "" {
		bndID, err := cryptox.RandomID("bnd")
		if err != nil {
			return nil, err
		}
		b := authz.PolicyBinding{
			ID:          bndID,
			ScopeID:     inv.ScopeID,
			RealmID:     rm.ID,
			SubjectType: authz.SubjectTypeAccount,
			SubjectID:   accountID,
			RoleID:      inv.RoleID,
			Inheritable: true,
			Reason:      "accepted invitation " + inv.ID,
			CreatedAt:   now,
		}
		if err := tx.CreateBinding(ctx, b); err != nil {
			return nil, err
		}
		binding = &b
	}

	bindingID := ""
	if binding != nil {
		bindingID = binding.ID
	}
	if err := s.auth.audit.RecordOnTx(ctx, tx, domainaudit.Input{
		RealmID:      rm.ID,
		ActorID:      accountID,
		IP:           meta.IP,
		RequestID:    meta.RequestID,
		ScopeID:      inv.ScopeID,
		ResourceType: "invitation",
		ResourceID:   inv.ID,
		Action:       action,
		Target:       inv.ID,
		Result:       domainaudit.OutcomeSuccess,
		After: map[string]any{
			"binding_id": bindingID,
			"role_id":    inv.RoleID,
			"used_count": inv.UsedCount + 1,
			"invited_by": inv.InvitedBy,
		},
		OccurredAt: now,
	}); err != nil {
		return nil, err
	}
	return binding, nil
}

func (s *InvitationService) validateAuthorityAndTargets(
	ctx context.Context,
	tx storage.Store,
	actor domainid.Principal,
	rm domainid.Realm,
	scopeID string,
	roleID string,
) (string, error) {
	// Verify inviter account is still active human.
	inviter, err := tx.GetAccountByID(ctx, actor.AccountID)
	if errors.Is(err, domain.ErrNotFound) {
		return "", ErrForbidden
	}
	if err != nil {
		return "", err
	}
	if inviter.Kind != domainid.AccountKindHuman || accountAvailable(inviter, s.auth.now().UTC()) != nil {
		return "", ErrForbidden
	}

	// Verify target scope exists, is active, and lies within Realm.RootScopeID subtree.
	node, err := tx.GetScopeNode(ctx, scopeID)
	if errors.Is(err, domain.ErrNotFound) || node.DeletedAt != nil {
		return "", ErrInvalidInvitation
	}
	if err != nil {
		return "", err
	}
	if rm.RootScopeID != "" && rm.RootScopeID != authz.RootScopeID {
		if !slices.Contains(node.AncestorIDs(), rm.RootScopeID) {
			return "", ErrForbidden
		}
	}

	if s.authorizer != nil {
		if err := s.authorizer(ctx, tx, actor, rm.ID, scopeID, roleID); err != nil {
			return "", err
		}
	}

	if roleID == "" {
		return "", nil
	}
	if !rm.System && roleID == domainid.SystemOwnerRoleID {
		return "", ErrForbidden
	}
	return computeRoleChainDigest(ctx, tx, rm, roleID)
}

func (s *InvitationService) checkExistingRecipient(ctx context.Context, tx storage.Store, realmID, actorID, recipientID string, now time.Time) error {
	if actorID == recipientID {
		return ErrForbidden
	}
	acc, err := tx.GetAccount(ctx, realmID, recipientID)
	if errors.Is(err, domain.ErrNotFound) {
		return ErrInvalidInvitation
	}
	if err != nil {
		return err
	}
	if acc.Kind != domainid.AccountKindHuman || accountAvailable(acc, now) != nil {
		return ErrAccountInactive
	}
	return nil
}

// computeRoleChainDigest hashes the entire role inheritance chain so any role edit or
// escalation invalidates previously issued pending invitations.
func computeRoleChainDigest(ctx context.Context, tx storage.PolicyStore, rm domainid.Realm, roleID string) (string, error) {
	h := sha256.New()
	enc := json.NewEncoder(h)
	seen := make(map[string]bool)
	cur := roleID
	for {
		if seen[cur] {
			return "", fmt.Errorf("%w: role inheritance cycle detected", ErrInvalidInvitation)
		}
		seen[cur] = true
		role, err := tx.GetRole(ctx, cur)
		if errors.Is(err, domain.ErrNotFound) {
			return "", ErrInvalidInvitation
		}
		if err != nil {
			return "", err
		}
		if !rm.System && role.SystemRealmOnly {
			return "", ErrForbidden
		}
		if role.RealmID != "" && role.RealmID != rm.ID {
			return "", ErrRealmMismatch
		}
		if err := enc.Encode([]any{
			role.ID,
			role.RealmID,
			role.ScopeID,
			role.SystemRealmOnly,
			role.AllowedScopeKinds,
			role.Rules,
			role.ConditionJSON,
			role.InheritsFrom,
		}); err != nil {
			return "", err
		}
		if role.InheritsFrom == "" {
			return hex.EncodeToString(h.Sum(nil)), nil
		}
		cur = role.InheritsFrom
	}
}

func requireHumanSessionPrincipal(ctx context.Context) (domainid.Principal, error) {
	p, ok := domainid.PrincipalFrom(ctx)
	if !ok || p.AccountID == "" || p.SessionID == "" || !invitationIDPattern.MatchString(p.AccountID) ||
		p.Kind != domainid.AccountKindHuman || p.CredentialKind != domainid.AuthenticatedSession || p.Ceiling != nil {
		return domainid.Principal{}, ErrForbidden
	}
	return p, nil
}

func normalizeInvitationInput(in *domainid.InvitationSpec) error {
	in.RealmID = strings.ToLower(strings.TrimSpace(in.RealmID))
	in.ScopeID = strings.TrimSpace(in.ScopeID)
	in.RoleID = strings.TrimSpace(in.RoleID)
	in.AccountID = strings.TrimSpace(in.AccountID)
	in.Email = strings.TrimSpace(in.Email)
	if in.TTL == 0 {
		in.TTL = 24 * time.Hour
	}
	if in.MaxUses == 0 {
		in.MaxUses = 1
	}
	if !realmIDPattern.MatchString(in.RealmID) ||
		!invitationIDPattern.MatchString(in.ScopeID) ||
		(in.RoleID != "" && !invitationIDPattern.MatchString(in.RoleID)) ||
		(in.AccountID != "" && (!invitationIDPattern.MatchString(in.AccountID) || in.Email != "")) ||
		in.TTL < time.Second || in.TTL > 30*24*time.Hour ||
		in.MaxUses < 1 || in.MaxUses > 100 ||
		((in.Email != "" || in.AccountID != "") && in.MaxUses != 1) {
		return ErrInvalidInvitation
	}
	if in.Email != "" {
		email, err := normalizeEmail(in.Email)
		if err != nil {
			return ErrInvalidInvitation
		}
		in.Email = email
	}
	return nil
}

func publicInvitation(inv domainid.Invitation) domainid.Invitation {
	inv.TokenHash = ""
	inv.RoleDigest = ""
	return inv
}
