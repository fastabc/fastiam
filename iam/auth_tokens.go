package iam

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	dompkg "github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/cryptox"
)

// IssuePAT creates a Personal Access Token for an account in in.RealmID.
// If ScopeID is empty and Permissions is empty, the token carries no CredentialCeiling.
// If ScopeID is non-empty, Permissions must be non-empty so a broken always-deny PAT is never minted.
func (s *AuthService) IssuePAT(ctx context.Context, in domainid.TokenSpec) (string, domainid.Credential, error) {
	return s.issueTokenCredential(ctx, domainid.CredentialTypePAT, in)
}

// IssueServiceKey creates a service-account credential key in in.RealmID.
func (s *AuthService) IssueServiceKey(ctx context.Context, in domainid.TokenSpec) (string, domainid.Credential, error) {
	return s.issueTokenCredential(ctx, domainid.CredentialTypeServiceKey, in)
}

// IssuePATOnTx persists PAT material in the caller's policy transaction.
// The caller owns authorization and must write its audit event on the same tx.
func (s *AuthService) IssuePATOnTx(ctx context.Context, tx storage.Store, in domainid.TokenSpec) (string, domainid.Credential, error) {
	if tx == nil {
		return "", domainid.Credential{}, dompkg.ErrInvalid
	}
	raw, cred, err := s.issueTokenCredentialOnStore(ctx, tx, domainid.CredentialTypePAT, in, false)
	cred.SecretHash = ""
	return raw, cred, err
}

func (s *AuthService) issueTokenCredential(ctx context.Context, credType domainid.CredentialType, in domainid.TokenSpec) (string, domainid.Credential, error) {
	var (
		raw  string
		cred domainid.Credential
	)
	err := s.withAuditTx(ctx, func(tx storage.Store) error {
		var txErr error
		raw, cred, txErr = s.issueTokenCredentialOnStore(ctx, tx, credType, in, true)
		return txErr
	})
	if err != nil {
		return "", domainid.Credential{}, err
	}
	cred.SecretHash = ""
	return raw, cred, nil
}

func (s *AuthService) issueTokenCredentialOnStore(ctx context.Context, st storage.Store, credType domainid.CredentialType, in domainid.TokenSpec, recordStandaloneAudit bool) (string, domainid.Credential, error) {
	rm, err := s.getRealmOnStore(ctx, st, in.RealmID)
	if err != nil {
		return "", domainid.Credential{}, err
	}
	if !rm.Enabled {
		return "", domainid.Credential{}, ErrRealmDisabled
	}
	acc, err := st.GetAccount(ctx, rm.ID, strings.TrimSpace(in.AccountID))
	if errors.Is(err, dompkg.ErrNotFound) {
		return "", domainid.Credential{}, ErrAccountInactive
	}
	if err != nil {
		return "", domainid.Credential{}, err
	}
	now := s.now().UTC()
	if availErr := accountAvailable(acc, now); availErr != nil {
		return "", domainid.Credential{}, availErr
	}

	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 255 {
		return "", domainid.Credential{}, fmt.Errorf("%w: credential name is required", ErrInvalidToken)
	}
	scopeID := strings.TrimSpace(in.ScopeID)
	var perms []string
	if len(in.Permissions) > 0 {
		perms = make([]string, 0, len(in.Permissions))
		seen := make(map[string]struct{}, len(in.Permissions))
		for _, p := range in.Permissions {
			p = strings.TrimSpace(p)
			if p == "" {
				return "", domainid.Credential{}, fmt.Errorf("%w: blank permission in credential ceiling", ErrInvalidToken)
			}
			if _, dup := seen[p]; !dup {
				seen[p] = struct{}{}
				perms = append(perms, p)
			}
		}
	}
	if scopeID != "" && len(perms) == 0 {
		return "", domainid.Credential{}, fmt.Errorf("%w: scoped token requires at least one explicit permission", ErrInvalidToken)
	}
	if in.TTL < 0 {
		return "", domainid.Credential{}, fmt.Errorf("%w: ttl cannot be negative", ErrInvalidToken)
	}

	var prefix, domain string
	if credType == domainid.CredentialTypeServiceKey {
		prefix = s.tokenPolicy.ServiceKeyPrefix(rm.ID)
		domain = s.tokenPolicy.ServiceKeyDomain(rm.ID)
	} else {
		prefix = s.tokenPolicy.PATPrefix(rm.ID)
		domain = s.tokenPolicy.PATDomain(rm.ID)
	}

	raw, digest, err := s.tokens.Issue(prefix, domain)
	if err != nil {
		return "", domainid.Credential{}, err
	}
	credID, err := cryptox.RandomID("cred")
	if err != nil {
		return "", domainid.Credential{}, err
	}
	var exp *time.Time
	if in.TTL > 0 {
		t := now.Add(in.TTL)
		exp = &t
	}
	cred := domainid.Credential{
		ID:          credID,
		RealmID:     rm.ID,
		AccountID:   acc.ID,
		Type:        credType,
		Name:        name,
		Prefix:      prefix + s.tokens.ActiveKeyID(),
		SecretHash:  digest,
		ScopeID:     scopeID,
		Permissions: perms,
		ExpiresAt:   exp,
		CreatedAt:   now,
	}
	if err := st.CreateCredential(ctx, cred); err != nil {
		return "", domainid.Credential{}, err
	}
	if recordStandaloneAudit {
		actorID, actorName := auditActorFromContext(ctx, acc.ID)
		if actorID == acc.ID && actorName == "" {
			actorName = strings.TrimSpace(acc.DisplayName)
			if actorName == "" {
				actorName = strings.TrimSpace(acc.Username)
			}
			if actorName == "" {
				actorName = strings.TrimSpace(acc.Email)
			}
		}
		if err := s.audit.RecordOnTx(ctx, st, domainaudit.Input{
			RealmID:      rm.ID,
			ActorID:      actorID,
			ActorName:    actorName,
			ScopeID:      scopeOrDefault(scopeID, rm.RootScopeID),
			ResourceType: "credential",
			ResourceID:   cred.ID,
			Action:       domainaudit.ActionTokenIssue,
			Target:       cred.ID,
			Result:       domainaudit.OutcomeSuccess,
			OccurredAt:   now,
		}); err != nil {
			return "", domainid.Credential{}, err
		}
	}
	cred.SecretHash = ""
	return raw, cred, nil
}

// RevokeCredential revokes a credential (PAT, service_key, etc.) scoped to realmID.
func (s *AuthService) RevokeCredential(ctx context.Context, realmID, credentialID string) error {
	err := s.store.RevokeCredential(ctx, strings.TrimSpace(realmID), strings.TrimSpace(credentialID))
	if errors.Is(err, dompkg.ErrNotFound) {
		return ErrTokenExpired
	}
	return err
}

// AuthenticatePAT validates a Personal Access Token strictly for expectedRealmID.
func (s *AuthService) AuthenticatePAT(ctx context.Context, expectedRealmID, rawToken string) (domainid.Principal, domainid.Credential, error) {
	return s.authenticateTokenCredentialOnStore(ctx, s.store, expectedRealmID, domainid.CredentialTypePAT, rawToken, true)
}

// AuthenticateServiceKey validates a service key token strictly for expectedRealmID.
func (s *AuthService) AuthenticateServiceKey(ctx context.Context, expectedRealmID, rawToken string) (domainid.Principal, domainid.Credential, error) {
	return s.authenticateTokenCredentialOnStore(ctx, s.store, expectedRealmID, domainid.CredentialTypeServiceKey, rawToken, true)
}

func (s *AuthService) authenticateTokenCredentialOnStore(
	ctx context.Context,
	st storage.Store,
	expectedRealmID string,
	credType domainid.CredentialType,
	rawToken string,
	allowTouch bool,
) (domainid.Principal, domainid.Credential, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Principal{}, domainid.Credential{}, err
	}
	expectedRealmID = strings.TrimSpace(expectedRealmID)
	rawToken = strings.TrimSpace(rawToken)
	if expectedRealmID == "" || rawToken == "" {
		return domainid.Principal{}, domainid.Credential{}, ErrUnauthorized
	}
	rm, err := s.getRealmOnStore(ctx, st, expectedRealmID)
	if err != nil {
		if errors.Is(err, ErrRealmNotFound) || errors.Is(err, dompkg.ErrNotFound) {
			return domainid.Principal{}, domainid.Credential{}, ErrUnauthorized
		}
		return domainid.Principal{}, domainid.Credential{}, err
	}
	if !rm.Enabled {
		return domainid.Principal{}, domainid.Credential{}, ErrRealmDisabled
	}

	var prefix, domain string
	if credType == domainid.CredentialTypeServiceKey {
		prefix = s.tokenPolicy.ServiceKeyPrefix(rm.ID)
		domain = s.tokenPolicy.ServiceKeyDomain(rm.ID)
	} else {
		prefix = s.tokenPolicy.PATPrefix(rm.ID)
		domain = s.tokenPolicy.PATDomain(rm.ID)
	}
	if !strings.HasPrefix(rawToken, prefix) {
		return domainid.Principal{}, domainid.Credential{}, ErrRealmMismatch
	}
	hash, err := s.tokens.Hash(prefix, domain, rawToken)
	if err != nil {
		return domainid.Principal{}, domainid.Credential{}, ErrUnauthorized
	}

	cred, err := st.GetCredentialBySecretHash(ctx, credType, hash)
	if err != nil {
		if errors.Is(err, dompkg.ErrNotFound) {
			return domainid.Principal{}, domainid.Credential{}, ErrTokenExpired
		}
		return domainid.Principal{}, domainid.Credential{}, err
	}
	now := s.now().UTC()
	if cred.RealmID != rm.ID {
		return domainid.Principal{}, domainid.Credential{}, ErrRealmMismatch
	}
	if cred.RevokedAt != nil || (cred.ExpiresAt != nil && !now.Before(*cred.ExpiresAt)) {
		return domainid.Principal{}, domainid.Credential{}, ErrTokenExpired
	}

	acc, err := st.GetAccount(ctx, rm.ID, cred.AccountID)
	if err != nil {
		if errors.Is(err, dompkg.ErrNotFound) {
			return domainid.Principal{}, domainid.Credential{}, ErrAccountInactive
		}
		return domainid.Principal{}, domainid.Credential{}, err
	}
	if accountAvailable(acc, now) != nil {
		return domainid.Principal{}, domainid.Credential{}, ErrAccountInactive
	}

	if allowTouch {
		cutoff := now.Add(-5 * time.Minute)
		if cred.LastUsedAt == nil || cred.LastUsedAt.Before(cutoff) {
			_ = st.TouchCredentialUsage(ctx, cred.ID, now, cutoff)
		}
	}

	var ceiling *domainid.CredentialCeiling
	if cred.ScopeID != "" || len(cred.Permissions) > 0 {
		ceiling = &domainid.CredentialCeiling{
			OwnerID:     cred.AccountID,
			ScopeID:     cred.ScopeID,
			Permissions: slices.Clone(cred.Permissions),
		}
	}

	return domainid.Principal{
		Kind: acc.Kind, CredentialKind: domainid.AuthenticatedCredentialKind(cred.Type), CredentialID: cred.ID,
		RealmID:     cred.RealmID,
		AccountID:   cred.AccountID,
		DisplayName: acc.DisplayName,
		Username:    acc.Username,
		Email:       acc.Email,
		AvatarURL:   acc.AvatarURL,
		Ceiling:     ceiling,
	}, cred, nil
}

// AuthenticateAnyToken parses the token prefix in O(1) to identify the target Realm and credential type,
// eliminating O(N) realm scans, and verifies the token against that exact Realm.
func (s *AuthService) AuthenticateAnyToken(ctx context.Context, rawToken string) (domainid.Principal, error) {
	return s.authenticateTokenOnStore(ctx, s.store, rawToken, true, domainid.AnyRealm())
}

// AuthenticateAnyTokenOnStore verifies rawToken using st directly (e.g., inside a read-only
// storage.WithSnapshot transaction) without opening secondary connections or performing writes.
func (s *AuthService) AuthenticateAnyTokenOnStore(ctx context.Context, st storage.Store, rawToken string) (domainid.Principal, error) {
	if st == nil {
		st = s.store
	}
	return s.authenticateTokenOnStore(ctx, st, rawToken, false, domainid.AnyRealm())
}

// authenticateTokenOnStore verifies explicit credentials even outside the
// allowed realm so permission gates can distinguish a valid foreign token
// from an invalid one. A rejected token never refreshes its activity.
func (s *AuthService) authenticateTokenOnStore(ctx context.Context, st storage.Store, rawToken string, allowTouch bool, allowedRealms domainid.RealmSet) (domainid.Principal, error) {
	if err := ctx.Err(); err != nil {
		return domainid.Principal{}, err
	}
	rawToken = strings.TrimSpace(rawToken)
	var prefix string
	sessBase := s.tokenPolicy.SessionTokenPrefix
	patBase := s.tokenPolicy.PATTokenPrefix
	svcBase := s.tokenPolicy.ServiceKeyTokenPrefix
	machineBase := s.tokenPolicy.MachineTokenPrefix
	switch {
	case strings.HasPrefix(rawToken, sessBase):
		prefix = sessBase
	case strings.HasPrefix(rawToken, patBase):
		prefix = patBase
	case strings.HasPrefix(rawToken, svcBase):
		prefix = svcBase
	case strings.HasPrefix(rawToken, machineBase):
		prefix = machineBase
	default:
		return domainid.Principal{}, ErrUnauthorized
	}
	realmID, ok := parseRealmFromToken(rawToken, prefix)
	if !ok {
		return domainid.Principal{}, ErrUnauthorized
	}
	allowed := allowedRealms.Has(realmID)
	var p domainid.Principal
	var err error
	switch prefix {
	case sessBase:
		p, _, err = s.authenticateSessionOnStore(ctx, st, realmID, rawToken, allowTouch && allowed)
	case patBase:
		p, _, err = s.authenticateTokenCredentialOnStore(ctx, st, realmID, domainid.CredentialTypePAT, rawToken, allowTouch && allowed)
	case svcBase:
		p, _, err = s.authenticateTokenCredentialOnStore(ctx, st, realmID, domainid.CredentialTypeServiceKey, rawToken, allowTouch && allowed)
	case machineBase:
		ref, hashErr := s.tokens.Hash(s.tokenPolicy.MachinePrefix(realmID), s.tokenPolicy.MachineDomain(realmID), rawToken)
		if hashErr != nil {
			return domainid.Principal{}, ErrInvalidAccessToken
		}
		p, err = s.verifyMachineCredential(ctx, st, realmID, ref, "")
	}
	if err == nil && !allowed {
		return domainid.Principal{}, ErrRealmMismatch
	}
	return p, err
}
