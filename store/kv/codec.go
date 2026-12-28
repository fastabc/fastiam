package kv

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store/internal/memstate"
)

const policyVersionSuffix = "meta/policy_version"

// Storage records include sensitive or internal fields omitted from public JSON.
type clientRecord struct {
	domainid.Client
	SecretHash string `json:"secret_hash,omitempty"`
}

type providerRecord struct {
	domainid.IdentityProvider
	ConfigCipher string `json:"config_cipher,omitempty"`
}

type accountRecord struct {
	domainid.Account
	FailedLoginAttempts int        `json:"failed_login_attempts,omitempty"`
	LastLoginFailureAt  *time.Time `json:"last_login_failure_at,omitempty"`
}

type credentialRecord struct {
	domainid.Credential
	SecretHash string `json:"secret_hash,omitempty"`
}

type sessionRecord struct {
	domainid.Session
	TokenHash string `json:"token_hash,omitempty"`
}

type invitationRecord struct {
	domainid.Invitation
	RoleDigest string `json:"role_digest,omitempty"`
	TokenHash  string `json:"token_hash,omitempty"`
}

type scopeRecord struct {
	authz.ScopeNode
	DeletedAtEpoch int64 `json:"deleted_at_epoch,omitempty"`
}

func encodeRevision(rev int64) []byte {
	return binary.BigEndian.AppendUint64(nil, uint64(rev))
}

func decodeRevision(value []byte) (int64, error) {
	if len(value) != 8 || int64(binary.BigEndian.Uint64(value)) <= 0 {
		return 0, errors.New("kv: invalid policy revision")
	}
	return int64(binary.BigEndian.Uint64(value)), nil
}

func encodeSession(sess domainid.Session) ([]byte, error) {
	return json.Marshal(sessionRecord{sess, sess.TokenHash})
}

func decodeSession(raw []byte) (domainid.Session, error) {
	var v sessionRecord
	if err := json.Unmarshal(raw, &v); err != nil {
		return domainid.Session{}, err
	}
	v.Session.TokenHash = v.TokenHash
	return v.Session, nil
}

func decodeCredential(raw []byte) (domainid.Credential, error) {
	var v credentialRecord
	if err := json.Unmarshal(raw, &v); err != nil {
		return domainid.Credential{}, err
	}
	v.Credential.SecretHash = v.SecretHash
	return v.Credential, nil
}

// isOwnedRelKey reports whether relKey belongs to one of this Store's own KV collections,
// ensuring keys from nested prefixes (e.g. "tenant/realms/x" under "iam/") are never touched.
func isOwnedRelKey(relKey string) bool {
	if relKey == policyVersionSuffix || relKey == transactionEpochSuffix {
		return true
	}
	if strings.HasPrefix(relKey, "idx/session_token/") {
		return !strings.Contains(strings.TrimPrefix(relKey, "idx/session_token/"), "/")
	}
	if strings.HasPrefix(relKey, "idx/cred_hash/") {
		rest := strings.TrimPrefix(relKey, "idx/cred_hash/")
		t, h, ok := strings.Cut(rest, "/")
		return ok && t != "" && h != "" && !strings.Contains(h, "/")
	}
	col, rest, ok := strings.Cut(relKey, "/")
	if !ok || rest == "" {
		return false
	}
	switch col {
	case "clients", "idps", "group_members":
		a, b, hasSlash := strings.Cut(rest, "/")
		return hasSlash && a != "" && b != "" && !strings.Contains(b, "/")
	case "realms", "retired_realms", "auth_codes", "access_tokens", "password_resets",
		"ext_ids", "accounts", "groups", "credentials", "sessions", "invitations",
		"scopes", "roles", "bindings", "grants", "audits", "login_events":
		return !strings.Contains(rest, "/")
	default:
		return false
	}
}

// encodeDirtyKey marshals a single mutated entity or index key from st.
// Returns (nil, false, nil) when the record no longer exists in st (signaling a delete).
func encodeDirtyKey(st *memstate.State, relKey string) ([]byte, bool, error) {
	if strings.HasPrefix(relKey, "idx/session_token/") {
		hash := strings.TrimPrefix(relKey, "idx/session_token/")
		for id, sess := range st.Sessions {
			if sess.TokenHash == hash {
				return []byte(id), true, nil
			}
		}
		return nil, false, nil
	}
	if strings.HasPrefix(relKey, "idx/cred_hash/") {
		rest := strings.TrimPrefix(relKey, "idx/cred_hash/")
		ct, hash, ok := strings.Cut(rest, "/")
		if !ok {
			return nil, false, nil
		}
		for id, c := range st.Credentials {
			if string(c.Type) == ct && c.SecretHash == hash {
				return []byte(id), true, nil
			}
		}
		return nil, false, nil
	}

	col, rest, ok := strings.Cut(relKey, "/")
	if !ok {
		return nil, false, nil
	}
	switch col {
	case "realms":
		v, exists := st.Realms[rest]
		if !exists {
			return nil, false, nil
		}
		b, err := json.Marshal(v)
		return b, true, err
	case "retired_realms":
		v, exists := st.RetiredRealms[rest]
		if !exists {
			return nil, false, nil
		}
		b, err := json.Marshal(v)
		return b, true, err
	case "clients":
		rm, id, ok := strings.Cut(rest, "/")
		if !ok {
			return nil, false, nil
		}
		v, exists := st.Clients[memstate.RealmKey{RealmID: rm, ID: id}]
		if !exists {
			return nil, false, nil
		}
		b, err := json.Marshal(clientRecord{v, v.SecretHash})
		return b, true, err
	case "auth_codes":
		v, exists := st.AuthCodes[rest]
		if !exists {
			return nil, false, nil
		}
		b, err := json.Marshal(v)
		return b, true, err
	case "access_tokens":
		v, exists := st.AccessTokens[rest]
		if !exists {
			return nil, false, nil
		}
		b, err := json.Marshal(v)
		return b, true, err
	case "password_resets":
		v, exists := st.PasswordResets[rest]
		if !exists {
			return nil, false, nil
		}
		b, err := json.Marshal(v)
		return b, true, err
	case "idps":
		rm, id, ok := strings.Cut(rest, "/")
		if !ok {
			return nil, false, nil
		}
		v, exists := st.IdPs[memstate.RealmKey{RealmID: rm, ID: id}]
		if !exists {
			return nil, false, nil
		}
		b, err := json.Marshal(providerRecord{v, v.ConfigCipher})
		return b, true, err
	case "ext_ids":
		v, exists := st.ExtIDs[rest]
		if !exists {
			return nil, false, nil
		}
		b, err := json.Marshal(v)
		return b, true, err
	case "accounts":
		v, exists := st.Accounts[rest]
		if !exists {
			return nil, false, nil
		}
		b, err := json.Marshal(accountRecord{v, v.FailedLoginAttempts, v.LastLoginFailureAt})
		return b, true, err
	case "groups":
		v, exists := st.Groups[rest]
		if !exists {
			return nil, false, nil
		}
		b, err := json.Marshal(v)
		return b, true, err
	case "group_members":
		gid, aid, ok := strings.Cut(rest, "/")
		if !ok {
			return nil, false, nil
		}
		if _, exists := st.GroupMembers[memstate.MemberKey{GroupID: gid, AccountID: aid}]; !exists {
			return nil, false, nil
		}
		return []byte("true"), true, nil
	case "credentials":
		v, exists := st.Credentials[rest]
		if !exists {
			return nil, false, nil
		}
		b, err := json.Marshal(credentialRecord{v, v.SecretHash})
		return b, true, err
	case "sessions":
		v, exists := st.Sessions[rest]
		if !exists {
			return nil, false, nil
		}
		b, err := encodeSession(v)
		return b, true, err
	case "invitations":
		v, exists := st.Invitations[rest]
		if !exists {
			return nil, false, nil
		}
		b, err := json.Marshal(invitationRecord{v, v.RoleDigest, v.TokenHash})
		return b, true, err
	case "scopes":
		v, exists := st.Scopes[rest]
		if !exists {
			return nil, false, nil
		}
		b, err := json.Marshal(scopeRecord{v, st.ScopeDeletedEpoch[rest]})
		return b, true, err
	case "roles":
		v, exists := st.Roles[rest]
		if !exists {
			return nil, false, nil
		}
		b, err := json.Marshal(v)
		return b, true, err
	case "bindings":
		v, exists := st.Bindings[rest]
		if !exists {
			return nil, false, nil
		}
		b, err := json.Marshal(v)
		return b, true, err
	case "grants":
		v, exists := st.Grants[rest]
		if !exists {
			return nil, false, nil
		}
		b, err := json.Marshal(v)
		return b, true, err
	case "audits":
		for i := len(st.Audits) - 1; i >= 0; i-- {
			if st.Audits[i].ID == rest {
				b, err := json.Marshal(st.Audits[i])
				return b, true, err
			}
		}
		return nil, false, nil
	case "login_events":
		for i := len(st.LoginEvents) - 1; i >= 0; i-- {
			if st.LoginEvents[i].ID == rest {
				b, err := json.Marshal(st.LoginEvents[i])
				return b, true, err
			}
		}
		return nil, false, nil
	default:
		return nil, false, nil
	}
}

// applyKVRecord incrementally applies one KV Put or Delete to a writable memstate.State.
// A consistent List contains each key once. Append immutable history directly
// during a full load rather than searching the growing slice for every record.
func applySnapshotRecord(st *memstate.State, relKey string, raw []byte) error {
	col, id, _ := strings.Cut(relKey, "/")
	switch col {
	case "audits":
		var v domainaudit.Event
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("kv: decode %s: %w", relKey, err)
		}
		if v.ID != id {
			return fmt.Errorf("kv: invalid audit ID for %s", relKey)
		}
		st.Audits = append(st.Audits, v)
	case "login_events":
		var v domainaudit.LoginEvent
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("kv: decode %s: %w", relKey, err)
		}
		if v.ID != id {
			return fmt.Errorf("kv: invalid login event ID for %s", relKey)
		}
		st.LoginEvents = append(st.LoginEvents, v)
	default:
		return applyKVRecord(st, relKey, raw, false)
	}
	return nil
}

func applyKVRecord(st *memstate.State, relKey string, raw []byte, deleted bool) error {
	if relKey == policyVersionSuffix {
		if deleted {
			st.PolicyVersion = 1
			return nil
		}
		rev, err := decodeRevision(raw)
		if err != nil {
			return err
		}
		st.PolicyVersion = rev
		return nil
	}
	// Secondary lookup indexes are derived directly from primary records in memstate.
	if strings.HasPrefix(relKey, "idx/") {
		return nil
	}
	col, rest, ok := strings.Cut(relKey, "/")
	if !ok {
		return nil
	}
	st.PrepareCollection(col)
	switch col {
	case "realms":
		if deleted {
			delete(st.Realms, rest)
			return nil
		}
		var v domainid.Realm
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("kv: decode %s: %w", relKey, err)
		}
		st.Realms[rest] = v
	case "retired_realms":
		if deleted {
			delete(st.RetiredRealms, rest)
			return nil
		}
		var v time.Time
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("kv: decode %s: %w", relKey, err)
		}
		st.RetiredRealms[rest] = v
	case "clients":
		rm, id, ok := strings.Cut(rest, "/")
		if !ok {
			return nil
		}
		if deleted {
			delete(st.Clients, memstate.RealmKey{RealmID: rm, ID: id})
			return nil
		}
		var v clientRecord
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("kv: decode %s: %w", relKey, err)
		}
		v.Client.SecretHash = v.SecretHash
		st.Clients[memstate.RealmKey{RealmID: v.RealmID, ID: v.ID}] = v.Client
	case "auth_codes":
		if deleted {
			delete(st.AuthCodes, rest)
			return nil
		}
		var v domainid.OAuthAuthCode
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("kv: decode %s: %w", relKey, err)
		}
		v.CodeHash = rest
		st.AuthCodes[rest] = v
	case "access_tokens":
		if deleted {
			delete(st.AccessTokens, rest)
			return nil
		}
		var v domainid.OAuthAccessToken
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("kv: decode %s: %w", relKey, err)
		}
		v.TokenHash = rest
		st.AccessTokens[rest] = v
	case "password_resets":
		if deleted {
			delete(st.PasswordResets, rest)
			return nil
		}
		var v domainid.PasswordReset
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("kv: decode %s: %w", relKey, err)
		}
		v.TokenHash = rest
		st.PasswordResets[rest] = v
	case "idps":
		rm, id, ok := strings.Cut(rest, "/")
		if !ok {
			return nil
		}
		if deleted {
			delete(st.IdPs, memstate.RealmKey{RealmID: rm, ID: id})
			return nil
		}
		var v providerRecord
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("kv: decode %s: %w", relKey, err)
		}
		v.IdentityProvider.ConfigCipher = v.ConfigCipher
		st.IdPs[memstate.RealmKey{RealmID: v.RealmID, ID: v.ID}] = v.IdentityProvider
	case "ext_ids":
		if deleted {
			delete(st.ExtIDs, rest)
			return nil
		}
		var v domainid.ExternalIdentity
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("kv: decode %s: %w", relKey, err)
		}
		st.ExtIDs[rest] = v
	case "accounts":
		if deleted {
			delete(st.Accounts, rest)
			return nil
		}
		var v accountRecord
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("kv: decode %s: %w", relKey, err)
		}
		v.Account.FailedLoginAttempts = v.FailedLoginAttempts
		v.Account.LastLoginFailureAt = v.LastLoginFailureAt
		st.Accounts[rest] = v.Account
	case "groups":
		if deleted {
			delete(st.Groups, rest)
			return nil
		}
		var v domainid.Group
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("kv: decode %s: %w", relKey, err)
		}
		st.Groups[rest] = v
	case "group_members":
		gid, aid, ok := strings.Cut(rest, "/")
		if !ok {
			return nil
		}
		mk := memstate.MemberKey{GroupID: gid, AccountID: aid}
		if deleted {
			delete(st.GroupMembers, mk)
		} else {
			st.GroupMembers[mk] = struct{}{}
		}
	case "credentials":
		if deleted {
			delete(st.Credentials, rest)
			return nil
		}
		v, err := decodeCredential(raw)
		if err != nil {
			return fmt.Errorf("kv: decode %s: %w", relKey, err)
		}
		st.Credentials[rest] = v
	case "sessions":
		if deleted {
			delete(st.Sessions, rest)
			return nil
		}
		v, err := decodeSession(raw)
		if err != nil {
			return fmt.Errorf("kv: decode %s: %w", relKey, err)
		}
		st.Sessions[rest] = v
	case "invitations":
		if deleted {
			delete(st.Invitations, rest)
			return nil
		}
		var v invitationRecord
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("kv: decode %s: %w", relKey, err)
		}
		v.Invitation.RoleDigest = v.RoleDigest
		v.Invitation.TokenHash = v.TokenHash
		st.Invitations[rest] = v.Invitation
	case "scopes":
		if deleted {
			delete(st.Scopes, rest)
			delete(st.ScopeDeletedEpoch, rest)
			return nil
		}
		var v scopeRecord
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("kv: decode %s: %w", relKey, err)
		}
		st.Scopes[rest] = v.ScopeNode
		if v.DeletedAtEpoch != 0 {
			st.ScopeDeletedEpoch[rest] = v.DeletedAtEpoch
		} else {
			delete(st.ScopeDeletedEpoch, rest)
		}
	case "roles":
		if deleted {
			delete(st.Roles, rest)
			return nil
		}
		var v authz.PolicyRole
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("kv: decode %s: %w", relKey, err)
		}
		st.Roles[rest] = v
	case "bindings":
		if deleted {
			delete(st.Bindings, rest)
			return nil
		}
		var v authz.PolicyBinding
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("kv: decode %s: %w", relKey, err)
		}
		st.Bindings[rest] = v
	case "grants":
		if deleted {
			delete(st.Grants, rest)
			return nil
		}
		var v authz.ResourceGrant
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("kv: decode %s: %w", relKey, err)
		}
		st.Grants[rest] = v
	case "audits":
		if deleted {
			for i := range st.Audits {
				if st.Audits[i].ID == rest {
					st.Audits = append(st.Audits[:i], st.Audits[i+1:]...)
					break
				}
			}
			return nil
		}
		var v domainaudit.Event
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("kv: decode %s: %w", relKey, err)
		}
		updated := false
		for i := range st.Audits {
			if st.Audits[i].ID == v.ID {
				st.Audits[i] = v
				updated = true
				break
			}
		}
		if !updated {
			st.Audits = append(st.Audits, v)
		}
	case "login_events":
		if deleted {
			for i := range st.LoginEvents {
				if st.LoginEvents[i].ID == rest {
					st.LoginEvents = append(st.LoginEvents[:i], st.LoginEvents[i+1:]...)
					break
				}
			}
			return nil
		}
		var v domainaudit.LoginEvent
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("kv: decode %s: %w", relKey, err)
		}
		updated := false
		for i := range st.LoginEvents {
			if st.LoginEvents[i].ID == v.ID {
				st.LoginEvents[i] = v
				updated = true
				break
			}
		}
		if !updated {
			st.LoginEvents = append(st.LoginEvents, v)
		}
	}
	return nil
}
