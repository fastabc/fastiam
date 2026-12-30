package iam

import (
	"context"
	"errors"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/cryptox"
)

// CreateOnTx validates and creates an invitation inside the caller's policy transaction.
// It enforces the same authority, scope, role-digest, and recipient checks as Create.
func (s *InvitationService) CreateOnTx(
	ctx context.Context,
	tx storage.Store,
	actor domainid.Principal,
	in domainid.InvitationSpec,
) (domainid.Invitation, string, error) {
	if err := normalizeInvitationInput(&in); err != nil {
		return domainid.Invitation{}, "", err
	}
	id, err := cryptox.RandomID("inv")
	if err != nil {
		return domainid.Invitation{}, "", err
	}
	now := s.auth.now().UTC()
	rm, err := tx.GetRealm(ctx, in.RealmID)
	if errors.Is(err, domain.ErrNotFound) {
		return domainid.Invitation{}, "", ErrRealmNotFound
	}
	if err != nil {
		return domainid.Invitation{}, "", err
	}
	if !rm.Enabled {
		return domainid.Invitation{}, "", ErrRealmDisabled
	}
	if in.AccountID == "" && !rm.AuthPolicy.PasswordLoginEnabled {
		return domainid.Invitation{}, "", ErrLocalPasswordDisabled
	}
	roleDigest, err := s.validateAuthorityAndTargets(ctx, tx, actor, rm, in.ScopeID, in.RoleID)
	if err != nil {
		return domainid.Invitation{}, "", err
	}
	if in.AccountID != "" {
		if err := s.checkExistingRecipient(ctx, tx, rm.ID, actor.AccountID, in.AccountID, now); err != nil {
			return domainid.Invitation{}, "", err
		}
		page, err := tx.PageInvitations(ctx, storage.InvitationFilter{
			RealmID:   rm.ID,
			ScopeID:   in.ScopeID,
			AccountID: in.AccountID,
			Status:    domainid.InvitationPending,
			Limit:     1,
		}, now)
		if err != nil {
			return domainid.Invitation{}, "", err
		}
		if page.Total != 0 {
			return domainid.Invitation{}, "", domain.ErrConflict
		}
	}
	rawProof, digest, err := s.auth.tokens.Issue(s.invitationTokenPrefix(rm.ID), s.invitationTokenDomain(rm.ID))
	if err != nil {
		return domainid.Invitation{}, "", err
	}
	inv := domainid.Invitation{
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
		return domainid.Invitation{}, "", err
	}
	meta := domain.RequestMetaFrom(ctx)
	if err := s.auth.audit.RecordOnTx(ctx, tx, domainaudit.Input{
		RealmID:      rm.ID,
		ActorID:      actor.AccountID,
		IP:           meta.IP,
		RequestID:    meta.RequestID,
		ScopeID:      inv.ScopeID,
		ResourceType: "invitation",
		ResourceID:   inv.ID,
		Action:       domainaudit.ActionInvitationCreate,
		Target:       inv.ID,
		Result:       domainaudit.OutcomeSuccess,
		After:        publicInvitation(inv),
		OccurredAt:   now,
	}); err != nil {
		return domainid.Invitation{}, "", err
	}
	return publicInvitation(inv), rawProof, nil
}
