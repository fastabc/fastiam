// Package memstate implements copy-on-write 12-port IAM state shared by store/memory and store/kv.
package memstate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
)

// RealmKey identifies an entity scoped by (RealmID, ID).
type RealmKey struct{ RealmID, ID string }

// MemberKey identifies a group membership edge (GroupID, AccountID).
type MemberKey struct{ GroupID, AccountID string }

// ChangeHook is invoked whenever a mutation modifies or deletes a logical KV record.
// Collection names match canonical KV prefixes (e.g. "realms", "sessions", "audits").
type ChangeHook func(collection, key string, deleted bool)

const (
	ownRealms uint32 = 1 << iota
	ownRetiredRealms
	ownClients
	ownAuthCodes
	ownAccessTokens
	ownPasswordResets
	ownIdPs
	ownExtIDs
	ownAccounts
	ownGroups
	ownGroupMembers
	ownCredentials
	ownSessions
	ownInvitations
	ownScopes
	ownScopeEpochs
	ownRoles
	ownBindings
	ownGrants
	ownAudits
	ownLoginEvents
)

var lastDeletedEpoch atomic.Int64

// NextDeletedEpoch allocates a strictly monotonic non-zero soft-delete batch ID.
func NextDeletedEpoch(now time.Time) int64 {
	candidate := now.UnixNano()
	if candidate <= 0 {
		candidate = 1
	}
	for {
		prev := lastDeletedEpoch.Load()
		next := candidate
		if next <= prev {
			next = prev + 1
		}
		if lastDeletedEpoch.CompareAndSwap(prev, next) {
			return next
		}
	}
}

// State holds all 12 IAM persistence collections with copy-on-write per-collection cloning.
// Once Freeze() is called, State is strictly immutable for concurrent readers and snapshots.
type State struct {
	PolicyVersion     int64
	Realms            map[string]domainid.Realm
	RetiredRealms     map[string]time.Time
	Clients           map[RealmKey]domainid.Client
	AuthCodes         map[string]domainid.OAuthAuthCode
	AccessTokens      map[string]domainid.OAuthAccessToken
	PasswordResets    map[string]domainid.PasswordReset
	IdPs              map[RealmKey]domainid.IdentityProvider
	ExtIDs            map[string]domainid.ExternalIdentity
	Accounts          map[string]domainid.Account
	Groups            map[string]domainid.Group
	GroupMembers      map[MemberKey]struct{}
	Credentials       map[string]domainid.Credential
	Sessions          map[string]domainid.Session
	Invitations       map[string]domainid.Invitation
	Scopes            map[string]authz.ScopeNode
	ScopeDeletedEpoch map[string]int64
	Roles             map[string]authz.PolicyRole
	Bindings          map[string]authz.PolicyBinding
	Grants            map[string]authz.ResourceGrant
	Audits            []domainaudit.Event
	LoginEvents       []domainaudit.LoginEvent

	owned    uint32
	onChange ChangeHook
}

// New creates an initialized State seeded with the root scope node and PolicyVersion=1.
func New() *State {
	now := time.Now().UTC()
	return &State{
		PolicyVersion:  1,
		Realms:         make(map[string]domainid.Realm),
		RetiredRealms:  make(map[string]time.Time),
		Clients:        make(map[RealmKey]domainid.Client),
		AuthCodes:      make(map[string]domainid.OAuthAuthCode),
		AccessTokens:   make(map[string]domainid.OAuthAccessToken),
		PasswordResets: make(map[string]domainid.PasswordReset),
		IdPs:           make(map[RealmKey]domainid.IdentityProvider),
		ExtIDs:         make(map[string]domainid.ExternalIdentity),
		Accounts:       make(map[string]domainid.Account),
		Groups:         make(map[string]domainid.Group),
		GroupMembers:   make(map[MemberKey]struct{}),
		Credentials:    make(map[string]domainid.Credential),
		Sessions:       make(map[string]domainid.Session),
		Invitations:    make(map[string]domainid.Invitation),
		Scopes: map[string]authz.ScopeNode{
			authz.RootScopeID: {
				ID:        authz.RootScopeID,
				Path:      "/" + authz.RootScopeID,
				Depth:     0,
				Kind:      authz.ScopeKindPlatform,
				Slug:      authz.RootScopeID,
				Name:      "Root",
				CreatedAt: now,
				UpdatedAt: now,
			},
		},
		ScopeDeletedEpoch: make(map[string]int64),
		Roles:             make(map[string]authz.PolicyRole),
		Bindings:          make(map[string]authz.PolicyBinding),
		Grants:            make(map[string]authz.ResourceGrant),
	}
}

// CloneShallow returns an O(1) copy-on-write view of s whose collections are cloned lazily on first write.
func (s *State) CloneShallow() *State {
	cp := *s
	cp.owned = 0
	cp.onChange = nil
	return &cp
}

// Freeze clears ownership bits and change hooks so s can be safely published for lock-free reads.
func (s *State) Freeze() {
	s.owned = 0
	s.onChange = nil
}

// SetChangeHook attaches a mutation observer (used by store/kv to collect minimal dirty keys).
func (s *State) SetChangeHook(fn ChangeHook) {
	s.onChange = fn
}

// PrepareCollection ensures the named KV collection has an unshared copy-on-write
// map or slice before direct record application (used by store/kv mirror sync).
func (s *State) PrepareCollection(col string) {
	switch col {
	case "realms":
		s.cowRealms()
	case "retired_realms":
		s.cowRetiredRealms()
	case "clients":
		s.cowClients()
	case "auth_codes":
		s.cowAuthCodes()
	case "access_tokens":
		s.cowAccessTokens()
	case "password_resets":
		s.cowPasswordResets()
	case "idps":
		s.cowIdPs()
	case "ext_ids":
		s.cowExtIDs()
	case "accounts":
		s.cowAccounts()
	case "groups":
		s.cowGroups()
	case "group_members":
		s.cowGroupMembers()
	case "credentials":
		s.cowCredentials()
	case "sessions":
		s.cowSessions()
	case "invitations":
		s.cowInvitations()
	case "scopes":
		s.cowScopes()
		s.cowScopeEpochs()
	case "roles":
		s.cowRoles()
	case "bindings":
		s.cowBindings()
	case "grants":
		s.cowGrants()
	case "audits":
		s.cowAudits()
	case "login_events":
		s.cowLoginEvents()
	}
}

func (s *State) emit(col, key string, deleted bool) {
	if s.onChange != nil {
		s.onChange(col, key, deleted)
	}
}

func (s *State) cowRealms() {
	if s.owned&ownRealms != 0 {
		return
	}
	next := make(map[string]domainid.Realm, len(s.Realms))
	for k, v := range s.Realms {
		next[k] = v.Clone()
	}
	s.Realms = next
	s.owned |= ownRealms
}

func (s *State) cowRetiredRealms() {
	if s.owned&ownRetiredRealms != 0 {
		return
	}
	s.RetiredRealms = maps.Clone(s.RetiredRealms)
	if s.RetiredRealms == nil {
		s.RetiredRealms = make(map[string]time.Time)
	}
	s.owned |= ownRetiredRealms
}

func (s *State) cowClients() {
	if s.owned&ownClients != 0 {
		return
	}
	next := make(map[RealmKey]domainid.Client, len(s.Clients))
	for k, v := range s.Clients {
		next[k] = v.Clone()
	}
	s.Clients = next
	s.owned |= ownClients
}

func (s *State) cowAuthCodes() {
	if s.owned&ownAuthCodes != 0 {
		return
	}
	s.AuthCodes = maps.Clone(s.AuthCodes)
	if s.AuthCodes == nil {
		s.AuthCodes = make(map[string]domainid.OAuthAuthCode)
	}
	s.owned |= ownAuthCodes
}

func (s *State) cowAccessTokens() {
	if s.owned&ownAccessTokens != 0 {
		return
	}
	next := make(map[string]domainid.OAuthAccessToken, len(s.AccessTokens))
	for k, v := range s.AccessTokens {
		next[k] = v.Clone()
	}
	s.AccessTokens = next
	s.owned |= ownAccessTokens
}

func (s *State) cowPasswordResets() {
	if s.owned&ownPasswordResets != 0 {
		return
	}
	s.PasswordResets = maps.Clone(s.PasswordResets)
	if s.PasswordResets == nil {
		s.PasswordResets = make(map[string]domainid.PasswordReset)
	}
	s.owned |= ownPasswordResets
}

func (s *State) cowIdPs() {
	if s.owned&ownIdPs != 0 {
		return
	}
	next := make(map[RealmKey]domainid.IdentityProvider, len(s.IdPs))
	for k, v := range s.IdPs {
		next[k] = v.Clone()
	}
	s.IdPs = next
	s.owned |= ownIdPs
}

func (s *State) cowExtIDs() {
	if s.owned&ownExtIDs != 0 {
		return
	}
	s.ExtIDs = maps.Clone(s.ExtIDs)
	if s.ExtIDs == nil {
		s.ExtIDs = make(map[string]domainid.ExternalIdentity)
	}
	s.owned |= ownExtIDs
}

func (s *State) cowAccounts() {
	if s.owned&ownAccounts != 0 {
		return
	}
	next := make(map[string]domainid.Account, len(s.Accounts))
	for k, v := range s.Accounts {
		next[k] = v.Clone()
	}
	s.Accounts = next
	s.owned |= ownAccounts
}

func (s *State) cowGroups() {
	if s.owned&ownGroups != 0 {
		return
	}
	next := make(map[string]domainid.Group, len(s.Groups))
	for k, v := range s.Groups {
		next[k] = v.Clone()
	}
	s.Groups = next
	s.owned |= ownGroups
}

func (s *State) cowGroupMembers() {
	if s.owned&ownGroupMembers != 0 {
		return
	}
	s.GroupMembers = maps.Clone(s.GroupMembers)
	if s.GroupMembers == nil {
		s.GroupMembers = make(map[MemberKey]struct{})
	}
	s.owned |= ownGroupMembers
}

func (s *State) cowCredentials() {
	if s.owned&ownCredentials != 0 {
		return
	}
	next := make(map[string]domainid.Credential, len(s.Credentials))
	for k, v := range s.Credentials {
		next[k] = v.Clone()
	}
	s.Credentials = next
	s.owned |= ownCredentials
}

func (s *State) cowSessions() {
	if s.owned&ownSessions != 0 {
		return
	}
	next := make(map[string]domainid.Session, len(s.Sessions))
	for k, v := range s.Sessions {
		next[k] = v.Clone()
	}
	s.Sessions = next
	s.owned |= ownSessions
}

func (s *State) cowInvitations() {
	if s.owned&ownInvitations != 0 {
		return
	}
	next := make(map[string]domainid.Invitation, len(s.Invitations))
	for k, v := range s.Invitations {
		next[k] = v.Clone()
	}
	s.Invitations = next
	s.owned |= ownInvitations
}

func (s *State) cowScopes() {
	if s.owned&ownScopes != 0 {
		return
	}
	next := make(map[string]authz.ScopeNode, len(s.Scopes))
	for k, v := range s.Scopes {
		next[k] = v.Clone()
	}
	s.Scopes = next
	s.owned |= ownScopes
}

func (s *State) cowScopeEpochs() {
	if s.owned&ownScopeEpochs != 0 {
		return
	}
	s.ScopeDeletedEpoch = maps.Clone(s.ScopeDeletedEpoch)
	if s.ScopeDeletedEpoch == nil {
		s.ScopeDeletedEpoch = make(map[string]int64)
	}
	s.owned |= ownScopeEpochs
}

func (s *State) cowRoles() {
	if s.owned&ownRoles != 0 {
		return
	}
	next := make(map[string]authz.PolicyRole, len(s.Roles))
	for k, v := range s.Roles {
		next[k] = v.Clone()
	}
	s.Roles = next
	s.owned |= ownRoles
}

func (s *State) cowBindings() {
	if s.owned&ownBindings != 0 {
		return
	}
	next := make(map[string]authz.PolicyBinding, len(s.Bindings))
	for k, v := range s.Bindings {
		next[k] = v.Clone()
	}
	s.Bindings = next
	s.owned |= ownBindings
}

func (s *State) cowGrants() {
	if s.owned&ownGrants != 0 {
		return
	}
	next := make(map[string]authz.ResourceGrant, len(s.Grants))
	for k, v := range s.Grants {
		next[k] = v.Clone()
	}
	s.Grants = next
	s.owned |= ownGrants
}

func (s *State) cowAudits() {
	if s.owned&ownAudits != 0 {
		return
	}
	s.Audits = slices.Clone(s.Audits)
	s.owned |= ownAudits
}

func (s *State) cowLoginEvents() {
	if s.owned&ownLoginEvents != 0 {
		return
	}
	s.LoginEvents = slices.Clone(s.LoginEvents)
	s.owned |= ownLoginEvents
}

// ExtIDHash computes the collision-free SHA-256 key over JSON [4]string matching store/gorm.
func ExtIDHash(realmID, providerID, issuer, subject string) string {
	buf, _ := json.Marshal([4]string{realmID, providerID, issuer, subject})
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:])
}

// SlicePage returns the paginated slice window and total count.
func SlicePage[T any](items []T, limit, offset int) ([]T, int) {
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

func cloneTime(p *time.Time) *time.Time {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func isTokenCredType(t domainid.CredentialType) bool {
	return t == domainid.CredentialTypePAT || t == domainid.CredentialTypeServiceKey
}
