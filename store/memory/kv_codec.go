package memory

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
)

// Storage records include fields deliberately omitted from public JSON.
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

// ExportRecords serializes sensitive storage records keyed by "<collection>/<id>".
// The result contains credential hashes and encrypted secrets. Never log or serve it.
func (s *Store) ExportRecords() (map[string][]byte, int64, error) {
	st, unlock := s.readLock()
	defer unlock()
	out := make(map[string][]byte, 32)
	put := func(key string, v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		out[key] = b
		return nil
	}
	for id, r := range st.realms {
		if err := put("realms/"+id, r); err != nil {
			return nil, 0, err
		}
	}
	for id, ts := range st.retiredRealms {
		if err := put("retired_realms/"+id, ts); err != nil {
			return nil, 0, err
		}
	}
	for k, c := range st.clients {
		if err := put("clients/"+k.realmID+"/"+k.id, clientRecord{c, c.SecretHash}); err != nil {
			return nil, 0, err
		}
	}
	for h, c := range st.authCodes {
		if err := put("auth_codes/"+h, c); err != nil {
			return nil, 0, err
		}
	}
	for h, t := range st.accessTokens {
		if err := put("access_tokens/"+h, t); err != nil {
			return nil, 0, err
		}
	}
	for h, p := range st.passwordResets {
		if err := put("password_resets/"+h, p); err != nil {
			return nil, 0, err
		}
	}
	for k, p := range st.idps {
		if err := put("idps/"+k.realmID+"/"+k.id, providerRecord{p, p.ConfigCipher}); err != nil {
			return nil, 0, err
		}
	}
	for h, ext := range st.extIDs {
		if err := put("ext_ids/"+h, ext); err != nil {
			return nil, 0, err
		}
	}
	for id, a := range st.accounts {
		if err := put("accounts/"+id, accountRecord{a, a.FailedLoginAttempts, a.LastLoginFailureAt}); err != nil {
			return nil, 0, err
		}
	}
	for id, g := range st.groups {
		if err := put("groups/"+id, g); err != nil {
			return nil, 0, err
		}
	}
	for mk := range st.groupMembers {
		if err := put("group_members/"+mk.groupID+"/"+mk.accountID, true); err != nil {
			return nil, 0, err
		}
	}
	for id, c := range st.credentials {
		if err := put("credentials/"+id, credentialRecord{c, c.SecretHash}); err != nil {
			return nil, 0, err
		}
	}
	for id, sess := range st.sessions {
		if err := put("sessions/"+id, sessionRecord{sess, sess.TokenHash}); err != nil {
			return nil, 0, err
		}
	}
	for id, inv := range st.invitations {
		if err := put("invitations/"+id, invitationRecord{inv, inv.RoleDigest, inv.TokenHash}); err != nil {
			return nil, 0, err
		}
	}
	for id, n := range st.scopes {
		if err := put("scopes/"+id, n); err != nil {
			return nil, 0, err
		}
	}
	for id, r := range st.roles {
		if err := put("roles/"+id, r); err != nil {
			return nil, 0, err
		}
	}
	for id, b := range st.bindings {
		if err := put("bindings/"+id, b); err != nil {
			return nil, 0, err
		}
	}
	for id, g := range st.grants {
		if err := put("grants/"+id, g); err != nil {
			return nil, 0, err
		}
	}
	for _, ev := range st.audits {
		if err := put("audits/"+ev.ID, ev); err != nil {
			return nil, 0, err
		}
	}
	for _, ev := range st.loginEvents {
		if err := put("login_events/"+ev.ID, ev); err != nil {
			return nil, 0, err
		}
	}
	return out, st.policyVersion, nil
}

// ImportRecords replaces the store state with records previously exported by ExportRecords.
func (s *Store) ImportRecords(records map[string][]byte, policyVersion int64) error {
	next := newState()
	if policyVersion > 0 {
		next.policyVersion = policyVersion
	}
	if len(records) > 0 {
		// Clear default root only if records contain explicit scopes.
		hasScopes := false
		for k := range records {
			if strings.HasPrefix(k, "scopes/") {
				hasScopes = true
				break
			}
		}
		if hasScopes {
			next.scopes = make(map[string]authz.ScopeNode)
		}
	}
	keys := make([]string, 0, len(records))
	for k := range records {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		col, rest, ok := strings.Cut(k, "/")
		if !ok {
			continue
		}
		raw := records[k]
		switch col {
		case "realms":
			var v domainid.Realm
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("memory: decode %s: %w", k, err)
			}
			next.realms[rest] = v
		case "retired_realms":
			var v time.Time
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("memory: decode %s: %w", k, err)
			}
			next.retiredRealms[rest] = v
		case "clients":
			var v clientRecord
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("memory: decode %s: %w", k, err)
			}
			v.Client.SecretHash = v.SecretHash
			next.clients[realmKey{v.RealmID, v.ID}] = v.Client
		case "auth_codes":
			var v domainid.OAuthAuthCode
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("memory: decode %s: %w", k, err)
			}
			v.CodeHash = rest
			next.authCodes[rest] = v
		case "access_tokens":
			var v domainid.OAuthAccessToken
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("memory: decode %s: %w", k, err)
			}
			v.TokenHash = rest
			next.accessTokens[rest] = v
		case "password_resets":
			var v domainid.PasswordReset
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("memory: decode %s: %w", k, err)
			}
			v.TokenHash = rest
			next.passwordResets[rest] = v
		case "idps":
			var v providerRecord
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("memory: decode %s: %w", k, err)
			}
			v.IdentityProvider.ConfigCipher = v.ConfigCipher
			next.idps[realmKey{v.RealmID, v.ID}] = v.IdentityProvider
		case "ext_ids":
			var v domainid.ExternalIdentity
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("memory: decode %s: %w", k, err)
			}
			next.extIDs[rest] = v
		case "accounts":
			var v accountRecord
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("memory: decode %s: %w", k, err)
			}
			v.Account.FailedLoginAttempts = v.FailedLoginAttempts
			v.Account.LastLoginFailureAt = v.LastLoginFailureAt
			next.accounts[rest] = v.Account
		case "groups":
			var v domainid.Group
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("memory: decode %s: %w", k, err)
			}
			next.groups[rest] = v
		case "group_members":
			gid, aid, ok := strings.Cut(rest, "/")
			if ok {
				next.groupMembers[memberKey{gid, aid}] = struct{}{}
			}
		case "credentials":
			var v credentialRecord
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("memory: decode %s: %w", k, err)
			}
			v.Credential.SecretHash = v.SecretHash
			next.credentials[rest] = v.Credential
		case "sessions":
			var v sessionRecord
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("memory: decode %s: %w", k, err)
			}
			v.Session.TokenHash = v.TokenHash
			next.sessions[rest] = v.Session
		case "invitations":
			var v invitationRecord
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("memory: decode %s: %w", k, err)
			}
			v.Invitation.RoleDigest = v.RoleDigest
			v.Invitation.TokenHash = v.TokenHash
			next.invitations[rest] = v.Invitation
		case "scopes":
			var v authz.ScopeNode
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("memory: decode %s: %w", k, err)
			}
			next.scopes[rest] = v
		case "roles":
			var v authz.PolicyRole
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("memory: decode %s: %w", k, err)
			}
			next.roles[rest] = v
		case "bindings":
			var v authz.PolicyBinding
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("memory: decode %s: %w", k, err)
			}
			next.bindings[rest] = v
		case "grants":
			var v authz.ResourceGrant
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("memory: decode %s: %w", k, err)
			}
			next.grants[rest] = v
		case "audits":
			var v domainaudit.Event
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("memory: decode %s: %w", k, err)
			}
			next.audits = append(next.audits, v)
		case "login_events":
			var v domainaudit.LoginEvent
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("memory: decode %s: %w", k, err)
			}
			next.loginEvents = append(next.loginEvents, v)
		}
	}
	s.root.writeMu.Lock()
	defer s.root.writeMu.Unlock()
	s.root.mu.Lock()
	s.root.cur = next
	s.root.mu.Unlock()
	return nil
}
