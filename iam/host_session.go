package iam

import (
	"context"
	"strings"

	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
)

// AuthenticateBoundSessionOnTx verifies a current human session bound to the
// resolver's binding key on the caller's transaction.
func (s *AuthService) AuthenticateBoundSessionOnTx(ctx context.Context, tx storage.Store, realm, rawToken string) (domainid.Principal, error) {
	if tx == nil {
		return domainid.Principal{}, ErrUnauthorized
	}
	wantBinding := resolveBindingKey(ctx, s.sessionBinding)
	rawToken = strings.TrimSpace(rawToken)
	actual, ok := parseRealmFromToken(rawToken, s.tokenPolicy.SessionTokenPrefix)
	if !ok {
		return domainid.Principal{}, ErrUnauthorized
	}
	if realm != "" && realm != actual {
		return domainid.Principal{}, ErrRealmMismatch
	}
	actor, _, err := s.authenticateSessionOnStore(ctx, tx, actual, rawToken, false)
	if err != nil {
		return domainid.Principal{}, err
	}
	if actor.Kind != domainid.AccountKindHuman || actor.CredentialKind != domainid.AuthenticatedSession || actor.SessionID == "" || actor.BindingKey != wantBinding || actor.Ceiling != nil {
		return domainid.Principal{}, ErrForbidden
	}
	return actor, nil
}
