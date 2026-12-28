package iam

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/fastabc/fastiam/audit"
	"github.com/fastabc/fastiam/authkit/oauth2"
	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/coord"
	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/cryptox"
)

const (
	defaultLoginRateLimit  = 20
	defaultLoginRateWindow = 5 * time.Minute
)

// SessionResult adds the HTTP cookie to the domain authentication result.
type SessionResult struct {
	domainid.AuthResult
	Cookie *http.Cookie `json:"-"`
}

// AuthService is fastiam's unified Realm-aware authentication engine.
type AuthService struct {
	store                storage.Store
	realms               *RealmRegistry
	clients              *ClientService
	idps                 *IdPService
	audit                *audit.Recorder
	hasher               password.Hasher
	dummyPasswordHash    string
	tokens               *cryptox.TokenRing
	tokenPolicy          TokenPolicy
	secretBox            *cryptox.SecretBox
	ephemeral            coord.EphemeralStore
	limiter              coord.Limiter
	oauthClient          *oauth2.Client
	totpIssuer           string
	loginRateLimit       int
	loginRateWindow      time.Duration
	allowPrivateOAuthIPs bool
	allowLoopbackOAuth   bool
	allowLoopbackLDAP    bool
	clientGrants         ClientGrantResolver
	sessionBinding       SessionBindingResolver
	realmPriority        RealmPriorityResolver
	now                  func() time.Time
}

// NewAuthService constructs a unified AuthService along with its Realm-scoped ClientService and IdPService.
func NewAuthService(store storage.Store, realms *RealmRegistry, cfg AuthConfig) (*AuthService, error) {
	if store == nil {
		return nil, errors.New("iam: store is required")
	}
	if realms == nil {
		realms = NewRealmRegistry(store)
	}
	tokens, err := NewTokenRing(cfg)
	if err != nil {
		return nil, err
	}
	tp := cfg.TokenPolicy
	tp.Ring = tokens
	tp = tp.Normalized()

	box, err := NewSecretBox(cfg)
	if err != nil {
		return nil, err
	}
	clients, err := NewClientService(store, realms, tokens)
	if err != nil {
		return nil, err
	}
	clients.clientGrants = cfg.ClientGrants
	clients.secretPrefix = tp.ClientSecretPrefix
	idps, err := NewIdPService(store, realms, box, cfg.AllowPrivateOAuthIPs)
	if err != nil {
		return nil, err
	}
	idps.SetAllowLoopback(cfg.AllowLoopbackOAuth)
	idps.SetAllowLoopbackLDAP(cfg.AllowLoopbackLDAP)

	ephemeral := cfg.Ephemeral
	limiter := cfg.Limiter
	if ephemeral == nil || limiter == nil {
		mem := coord.NewMemory(4096)
		if ephemeral == nil {
			ephemeral = mem
		}
		if limiter == nil {
			limiter = mem
		}
	}

	aud := cfg.Audit
	if aud == nil {
		aud = audit.NewRecorder(store)
	}
	hasher := cfg.Hasher
	if hasher == nil {
		hasher = password.DefaultHasher()
	}
	dummyHash, err := hasher.Hash("fastiam-dummy-timing-guard-2026!")
	if err != nil {
		return nil, fmt.Errorf("iam: initialize password hasher: %w", err)
	}
	if dummyHash == "" {
		return nil, errors.New("iam: password hasher returned an empty hash")
	}
	oauthCl := cfg.OAuthClient
	if oauthCl == nil {
		oauthCl = oauth2.NewClient(
			oauth2.WithAllowPrivateIPs(cfg.AllowPrivateOAuthIPs),
			oauth2.WithAllowLoopback(cfg.AllowLoopbackOAuth),
		)
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	clients.SetAudit(aud)
	clients.SetClock(nowFn)
	idps.SetAudit(aud)
	idps.SetClock(nowFn)
	issuer := strings.TrimSpace(cfg.TOTPIssuer)
	if issuer == "" {
		issuer = "FastIAM"
	}
	rateLimit := cfg.LoginRateLimit
	if rateLimit == 0 {
		rateLimit = defaultLoginRateLimit
	}
	rateWindow := cfg.LoginRateWindow
	if rateWindow <= 0 {
		rateWindow = defaultLoginRateWindow
	}
	binding := cfg.SessionBinding
	if binding == nil {
		binding = DefaultSessionBindingResolver{}
	}

	return &AuthService{
		store:                store,
		realms:               realms,
		clients:              clients,
		idps:                 idps,
		audit:                aud,
		hasher:               hasher,
		dummyPasswordHash:    dummyHash,
		tokens:               tokens,
		tokenPolicy:          tp,
		secretBox:            box,
		ephemeral:            ephemeral,
		limiter:              limiter,
		oauthClient:          oauthCl,
		totpIssuer:           issuer,
		loginRateLimit:       rateLimit,
		loginRateWindow:      rateWindow,
		clientGrants:         cfg.ClientGrants,
		sessionBinding:       binding,
		realmPriority:        cfg.RealmPriority,
		allowPrivateOAuthIPs: cfg.AllowPrivateOAuthIPs,
		allowLoopbackOAuth:   cfg.AllowLoopbackOAuth,
		allowLoopbackLDAP:    cfg.AllowLoopbackLDAP,
		now:                  nowFn,
	}, nil
}

func (s *AuthService) Realms() *RealmRegistry                 { return s.realms }
func (s *AuthService) Clients() *ClientService                { return s.clients }
func (s *AuthService) IdPs() *IdPService                      { return s.idps }
func (s *AuthService) Audit() *audit.Recorder                 { return s.audit }
func (s *AuthService) SecretBox() *cryptox.SecretBox          { return s.secretBox }
func (s *AuthService) TokenRing() *cryptox.TokenRing          { return s.tokens }
func (s *AuthService) TokenPolicy() TokenPolicy               { return s.tokenPolicy }
func (s *AuthService) Hasher() password.Hasher                { return s.hasher }
func (s *AuthService) Ephemeral() coord.EphemeralStore        { return s.ephemeral }
func (s *AuthService) Limiter() coord.Limiter                 { return s.limiter }
func (s *AuthService) TOTPIssuer() string                     { return s.totpIssuer }
func (s *AuthService) SessionBinding() SessionBindingResolver { return s.sessionBinding }

// ListSessions returns active and historical sessions for an account within realmID.
func (s *AuthService) ListSessions(ctx context.Context, realmID, accountID string) ([]domainid.Session, error) {
	return s.store.ListAccountSessions(ctx, strings.TrimSpace(realmID), strings.TrimSpace(accountID))
}

// ListCredentials returns credentials of credType for an account within realmID.
func (s *AuthService) ListCredentials(ctx context.Context, realmID, accountID string, credType domainid.CredentialType) ([]domainid.Credential, error) {
	return s.store.ListCredentials(ctx, strings.TrimSpace(realmID), strings.TrimSpace(accountID), domainid.CredentialType(strings.TrimSpace(string(credType))))
}

func (s *AuthService) SetOAuthClient(cl *oauth2.Client) {
	if cl != nil {
		s.oauthClient = cl
	}
}

func (s *AuthService) sessionPrefixBase() string { return s.tokenPolicy.SessionTokenPrefix }
func (s *AuthService) patPrefixBase() string     { return s.tokenPolicy.PATTokenPrefix }
func (s *AuthService) svcPrefixBase() string     { return s.tokenPolicy.ServiceKeyTokenPrefix }
func (s *AuthService) machinePrefixBase() string { return s.tokenPolicy.MachineTokenPrefix }

func (s *AuthService) sessionTokenPrefix(realmID string) string {
	return s.tokenPolicy.SessionPrefix(realmID)
}
func (s *AuthService) patTokenPrefix(realmID string) string { return s.tokenPolicy.PATPrefix(realmID) }
func (s *AuthService) svcTokenPrefix(realmID string) string {
	return s.tokenPolicy.ServiceKeyPrefix(realmID)
}
func (s *AuthService) resetTokenPrefix(realmID string) string {
	return s.tokenPolicy.ResetPrefix(realmID)
}

func sessionTokenDomain(realmID string) string { return (TokenPolicy{}).SessionDomain(realmID) }
func patTokenDomain(realmID string) string     { return (TokenPolicy{}).PATDomain(realmID) }
func svcTokenDomain(realmID string) string     { return (TokenPolicy{}).ServiceKeyDomain(realmID) }
func resetTokenDomain(realmID string) string   { return (TokenPolicy{}).ResetDomain(realmID) }

func (s *AuthService) getRealmOnStore(ctx context.Context, st storage.Store, realmID string) (domainid.Realm, error) {
	// Host-supplied Store adapters may be values containing maps or slices.
	// The cache is only an optimization: use an authoritative read when
	// interface identity is not comparable, including for caller snapshots.
	if reflect.ValueOf(st).Comparable() && reflect.ValueOf(s.store).Comparable() && st == s.store {
		return s.realms.Get(ctx, realmID)
	}
	rm, err := st.GetRealm(ctx, realmID)
	if errors.Is(err, domain.ErrNotFound) {
		return domainid.Realm{}, ErrRealmNotFound
	}
	if err != nil {
		return domainid.Realm{}, err
	}
	return rm, nil
}

func parseRealmFromToken(rawToken, basePrefix string) (string, bool) {
	rest, ok := strings.CutPrefix(rawToken, basePrefix)
	if !ok {
		return "", false
	}
	realmID, _, hasDot := strings.Cut(rest, ".")
	if !hasDot || !realmIDPattern.MatchString(realmID) {
		return "", false
	}
	return realmID, true
}

func accountAvailable(acc domainid.Account, now time.Time) error {
	avail := domainid.EvaluateAccountAvailability(acc, now)
	if avail.Available {
		return nil
	}
	switch avail.EffectiveStatus {
	case domainid.AccountEffectiveExpired:
		return ErrAccountExpired
	case domainid.AccountEffectiveLockedPermanent, domainid.AccountEffectiveTempLocked:
		return ErrAccountLocked
	default:
		return ErrAccountInactive
	}
}

func failureReasonForAvailability(err error) string {
	switch {
	case errors.Is(err, ErrAccountExpired):
		return "expired_account"
	case errors.Is(err, ErrAccountLocked):
		return "locked_account"
	default:
		return "inactive_account"
	}
}

func (s *AuthService) recordSimpleLoginFailure(ctx context.Context, realmID, accountID, identifier, ip, ua, method, reason string) error {
	return s.audit.AppendLoginEvent(ctx, domainaudit.LoginEventInput{
		RealmID:       realmID,
		AccountID:     accountID,
		Identifier:    identifier,
		IP:            ip,
		UserAgent:     ua,
		Method:        method,
		Result:        domainaudit.LoginOutcomeFailure,
		FailureReason: reason,
		OccurredAt:    s.now().UTC(),
	})
}

func bindDefaultRoleOnTx(ctx context.Context, tx storage.Store, rm domainid.Realm, accountID, roleID, reason string, now time.Time) error {
	roleID = strings.TrimSpace(roleID)
	if roleID == "" {
		return nil
	}
	if !rm.System && roleID == domainid.SystemOwnerRoleID {
		return ErrForbidden
	}
	role, err := tx.GetRole(ctx, roleID)
	if err != nil {
		return err
	}
	if !rm.System && role.SystemRealmOnly {
		return ErrForbidden
	}
	if role.RealmID != "" && role.RealmID != rm.ID {
		return ErrRealmMismatch
	}
	bndID, err := cryptox.RandomID("bnd")
	if err != nil {
		return err
	}
	return tx.CreateBinding(ctx, authz.PolicyBinding{
		ID:          bndID,
		ScopeID:     rm.RootScopeID,
		RealmID:     rm.ID,
		SubjectType: authz.SubjectTypeAccount,
		SubjectID:   accountID,
		RoleID:      role.ID,
		Inheritable: true,
		Reason:      reason,
		CreatedAt:   now,
	})
}

func scopeOrDefault(scopeID, fallback string) string {
	if scopeID != "" {
		return scopeID
	}
	return fallback
}

func lockAccountForLoginOnTx(ctx context.Context, tx storage.Store, realmID string, acc domainid.Account) (domainid.Account, error) {
	lockIdent := strings.TrimSpace(acc.Email)
	if lockIdent == "" {
		lockIdent = strings.TrimSpace(acc.Username)
	}
	if lockIdent != "" {
		return tx.LockAccountForLogin(ctx, realmID, lockIdent)
	}
	return tx.GetAccount(ctx, realmID, acc.ID)
}
