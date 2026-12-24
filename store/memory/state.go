// Package memory provides a concurrency-safe, transactional in-memory implementation
// of store.Store with copy-on-write rollback and repeatable-read snapshots.
package memory

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"sync"
	"time"

	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
)

type realmKey struct{ realmID, id string }
type extIDKey struct{ realmID, providerID, issuer, subject string }
type authTokKey struct{ kind, tokenHash string }
type memberKey struct{ groupID, accountID string }

const (
	authTokPasswordReset = "password_reset"
	authTokOAuthCode     = "oauth_code"
	authTokOAuthToken    = "oauth_token"
)

type state struct {
	policyVersion  int64
	realms         map[string]domainid.Realm
	retiredRealms  map[string]time.Time
	clients        map[realmKey]domainid.Client
	authCodes      map[string]domainid.OAuthAuthCode
	accessTokens   map[string]domainid.OAuthAccessToken
	passwordResets map[string]domainid.PasswordReset
	idps           map[realmKey]domainid.IdentityProvider
	extIDs         map[string]domainid.ExternalIdentity
	accounts       map[string]domainid.Account
	groups         map[string]domainid.Group
	groupMembers   map[memberKey]struct{}
	credentials    map[string]domainid.Credential
	sessions       map[string]domainid.Session
	invitations    map[string]domainid.Invitation
	scopes         map[string]authz.ScopeNode
	roles          map[string]authz.PolicyRole
	bindings       map[string]authz.PolicyBinding
	grants         map[string]authz.ResourceGrant
	audits         []domainaudit.Event
	loginEvents    []domainaudit.LoginEvent
}

func newState() *state {
	now := time.Now().UTC()
	return &state{
		policyVersion:  1,
		realms:         make(map[string]domainid.Realm),
		retiredRealms:  make(map[string]time.Time),
		clients:        make(map[realmKey]domainid.Client),
		authCodes:      make(map[string]domainid.OAuthAuthCode),
		accessTokens:   make(map[string]domainid.OAuthAccessToken),
		passwordResets: make(map[string]domainid.PasswordReset),
		idps:           make(map[realmKey]domainid.IdentityProvider),
		extIDs:         make(map[string]domainid.ExternalIdentity),
		accounts:       make(map[string]domainid.Account),
		groups:         make(map[string]domainid.Group),
		groupMembers:   make(map[memberKey]struct{}),
		credentials:    make(map[string]domainid.Credential),
		sessions:       make(map[string]domainid.Session),
		invitations:    make(map[string]domainid.Invitation),
		scopes: map[string]authz.ScopeNode{
			authz.RootScopeID: {
				ID:        authz.RootScopeID,
				Path:      "/" + authz.RootScopeID,
				Depth:     0,
				Kind:      "platform",
				Slug:      authz.RootScopeID,
				Name:      "Root",
				CreatedAt: now,
				UpdatedAt: now,
			},
		},
		roles:    make(map[string]authz.PolicyRole),
		bindings: make(map[string]authz.PolicyBinding),
		grants:   make(map[string]authz.ResourceGrant),
	}
}

func (s *state) clone() *state {
	cp := &state{
		policyVersion:  s.policyVersion,
		realms:         make(map[string]domainid.Realm, len(s.realms)),
		retiredRealms:  make(map[string]time.Time, len(s.retiredRealms)),
		clients:        make(map[realmKey]domainid.Client, len(s.clients)),
		authCodes:      make(map[string]domainid.OAuthAuthCode, len(s.authCodes)),
		accessTokens:   make(map[string]domainid.OAuthAccessToken, len(s.accessTokens)),
		passwordResets: make(map[string]domainid.PasswordReset, len(s.passwordResets)),
		idps:           make(map[realmKey]domainid.IdentityProvider, len(s.idps)),
		extIDs:         make(map[string]domainid.ExternalIdentity, len(s.extIDs)),
		accounts:       make(map[string]domainid.Account, len(s.accounts)),
		groups:         make(map[string]domainid.Group, len(s.groups)),
		groupMembers:   make(map[memberKey]struct{}, len(s.groupMembers)),
		credentials:    make(map[string]domainid.Credential, len(s.credentials)),
		sessions:       make(map[string]domainid.Session, len(s.sessions)),
		invitations:    make(map[string]domainid.Invitation, len(s.invitations)),
		scopes:         make(map[string]authz.ScopeNode, len(s.scopes)),
		roles:          make(map[string]authz.PolicyRole, len(s.roles)),
		bindings:       make(map[string]authz.PolicyBinding, len(s.bindings)),
		grants:         make(map[string]authz.ResourceGrant, len(s.grants)),
		audits:         slices.Clone(s.audits),
		loginEvents:    slices.Clone(s.loginEvents),
	}
	for k, v := range s.realms {
		cp.realms[k] = v.Clone()
	}
	for k, v := range s.retiredRealms {
		cp.retiredRealms[k] = v
	}
	for k, v := range s.clients {
		cp.clients[k] = v.Clone()
	}
	for k, v := range s.authCodes {
		cp.authCodes[k] = v
	}
	for k, v := range s.accessTokens {
		cp.accessTokens[k] = v.Clone()
	}
	for k, v := range s.passwordResets {
		cp.passwordResets[k] = v
	}
	for k, v := range s.idps {
		cp.idps[k] = v.Clone()
	}
	for k, v := range s.extIDs {
		cp.extIDs[k] = v
	}
	for k, v := range s.accounts {
		cp.accounts[k] = v.Clone()
	}
	for k, v := range s.groups {
		cp.groups[k] = v.Clone()
	}
	for k := range s.groupMembers {
		cp.groupMembers[k] = struct{}{}
	}
	for k, v := range s.credentials {
		cp.credentials[k] = v.Clone()
	}
	for k, v := range s.sessions {
		cp.sessions[k] = v.Clone()
	}
	for k, v := range s.invitations {
		cp.invitations[k] = v.Clone()
	}
	for k, v := range s.scopes {
		cp.scopes[k] = v.Clone()
	}
	for k, v := range s.roles {
		cp.roles[k] = v.Clone()
	}
	for k, v := range s.bindings {
		cp.bindings[k] = v.Clone()
	}
	for k, v := range s.grants {
		cp.grants[k] = v.Clone()
	}
	return cp
}

// Store implements store.Store in memory with full transactional rollback and snapshot isolation.
type Store struct {
	root        *rootState
	tx          *state
	readOnly    bool
	fenceDirty  *bool
	fenceBase   int64
	hasFence    bool
}

type rootState struct {
	mu      sync.Mutex
	cur     *state
	writeMu sync.Mutex
}

var _ store.Store = (*Store)(nil)

// New creates an empty transactional in-memory store seeded with root scope and PolicyVersion=1.
func New() *Store {
	return &Store{root: &rootState{cur: newState()}}
}

func (s *Store) Close() error { return nil }

func (s *Store) PolicySnapshotBaseVersion() int64 {
	if s.hasFence && s.fenceDirty != nil && !*s.fenceDirty {
		return s.fenceBase
	}
	return 0
}

func (s *Store) markDirty() {
	if s.fenceDirty != nil {
		*s.fenceDirty = true
	}
}

func (s *Store) readLock() (*state, func()) {
	if s.tx != nil {
		return s.tx, func() {}
	}
	s.root.mu.Lock()
	return s.root.cur, s.root.mu.Unlock
}

func (s *Store) writeLock() (*state, func()) {
	if s.tx != nil {
		return s.tx, func() {}
	}
	// A root write must not be overwritten by a transaction's older draft.
	s.root.writeMu.Lock()
	s.root.mu.Lock()
	return s.root.cur, func() {
		s.root.mu.Unlock()
		s.root.writeMu.Unlock()
	}
}

func extIDHash(realmID, providerID, issuer, subject string) string {
	sum := sha256.Sum256([]byte(realmID + "\x00" + providerID + "\x00" + issuer + "\x00" + subject))
	return hex.EncodeToString(sum[:])
}

func slicePage[T any](items []T, limit, offset int) ([]T, int) {
	total := len(items)
	if offset < 0 {
		offset = 0
	}
	if offset >= total {
		return []T{}, total
	}
	end := total
	if limit > 0 && limit < total-offset {
		end = offset + limit
	}
	return items[offset:end], total
}

func containsFold(haystack, needle string) bool {
	return strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
}
