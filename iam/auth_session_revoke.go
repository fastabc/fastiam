package iam

import (
	"context"

	domainaudit "github.com/fastabc/fastiam/domain/audit"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
)

// RevokeOtherOwnSessions revokes every active session belonging to the
// authenticated human session's account except the current session itself.
func (s *AuthService) RevokeOtherOwnSessions(ctx context.Context) (int, error) {
	p, ok := domainid.PrincipalFrom(ctx)
	if !ok || p.Kind != domainid.AccountKindHuman || p.CredentialKind != domainid.AuthenticatedSession || p.SessionID == "" {
		return 0, ErrForbidden
	}
	revoked := 0
	err := s.withAuditTx(ctx, func(tx storage.Store) error {
		actor, err := s.VerifyDeferredCredentialOnStore(ctx, tx, p, "")
		if err != nil {
			return err
		}
		now := s.now().UTC()
		scopeID := ""
		if rm, err := tx.GetRealm(ctx, actor.RealmID); err == nil {
			scopeID = rm.RootScopeID
		}
		list, err := tx.ListAccountSessions(ctx, actor.RealmID, actor.AccountID)
		if err != nil {
			return err
		}
		for _, sess := range list {
			if sess.ID == actor.SessionID || sess.RevokedAt != nil || !sess.ExpiresAt.After(now) {
				continue
			}
			if err := tx.RevokeSession(ctx, actor.RealmID, sess.ID); err != nil {
				return err
			}
			revoked++
		}
		if revoked == 0 {
			return nil
		}
		return s.audit.RecordOnTx(ctx, tx, domainaudit.Input{
			RealmID:      actor.RealmID,
			ActorID:      actor.AccountID,
			ActorName:    actor.DisplayName,
			ScopeID:      scopeID,
			ResourceType: "session",
			ResourceID:   actor.AccountID,
			Action:       domainaudit.ActionTokenRevoke,
			Target:       actor.AccountID,
			Result:       domainaudit.OutcomeSuccess,
			Detail:       map[string]any{"revoked_other_sessions": revoked},
			OccurredAt:   now,
		})
	})
	return revoked, err
}
