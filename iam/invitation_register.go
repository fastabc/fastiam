package iam

import (
	"context"
	"errors"
	"strings"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/netx"
)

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
	if s.auth.loginRateLimit > 0 && s.auth.limiter != nil {
		ip := meta.IP
		if ip == "" {
			ip = domain.RequestMetaFrom(ctx).IP
		}
		var rateIP string
		if addr, err := netx.ParseRemoteAddr(ip); err == nil {
			rateIP = addr.String()
		}
		if rateIP == "" {
			rateIP = "unknown"
		}
		key := "register_invite:" + rm.ID + ":" + rateIP
		allowed, resetAt, err := s.auth.limiter.Take(ctx, key, s.auth.loginRateLimit, s.auth.loginRateWindow)
		if err != nil {
			return InvitationRegisterResult{}, err
		}
		if !allowed {
			return InvitationRegisterResult{}, RateLimitError{Retry: resetAt}
		}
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
	if _, err := s.auth.store.GetAccountByEmail(ctx, rm.ID, email); err == nil {
		return InvitationRegisterResult{}, domain.ErrConflict
	} else if !errors.Is(err, domain.ErrNotFound) {
		return InvitationRegisterResult{}, err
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
		acc     domainid.Account
		authRes SessionResult
		binding *authz.PolicyBinding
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
		if err := s.auth.validateRealmPassword(latestRealm, in.Password); err != nil {
			return err
		}
		if username != "" && !latestRealm.AuthPolicy.AllowProfileUsername {
			return ErrForbidden
		}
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
		authRes, err = s.auth.issueSession(ctx, tx, latestRealm, acc, pwHash, nil, "", "", "", meta.IP, meta.UserAgent, "invitation", meta.HTTPS, now)
		return err
	})
	if err != nil {
		return InvitationRegisterResult{}, err
	}
	return InvitationRegisterResult{
		SessionResult: authRes,
		Binding:       binding,
	}, nil
}
