package memstate

import (
	"sort"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
)

func (st *State) CreateCredential(c domainid.Credential) error {
	if _, exists := st.Credentials[c.ID]; exists {
		return domain.ErrConflict
	}
	if isTokenCredType(c.Type) && c.SecretHash != "" {
		for _, other := range st.Credentials {
			if other.Type == c.Type && other.SecretHash == c.SecretHash {
				return domain.ErrConflict
			}
		}
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	st.cowCredentials()
	st.Credentials[c.ID] = c.Clone()
	st.emit("credentials", c.ID, false)
	if isTokenCredType(c.Type) && c.SecretHash != "" {
		st.emit("idx/cred_hash", string(c.Type)+"/"+c.SecretHash, false)
	}
	return nil
}

func (st *State) UpsertCredential(c domainid.Credential) error {
	if isTokenCredType(c.Type) && c.SecretHash != "" {
		for _, other := range st.Credentials {
			if other.ID != c.ID && other.Type == c.Type && other.SecretHash == c.SecretHash {
				return domain.ErrConflict
			}
		}
	}
	var oldHash string
	var oldType domainid.CredentialType
	if existing, ok := st.Credentials[c.ID]; ok {
		c.CreatedAt = existing.CreatedAt
		oldHash = existing.SecretHash
		oldType = existing.Type
	} else if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	st.cowCredentials()
	st.Credentials[c.ID] = c.Clone()
	st.emit("credentials", c.ID, false)
	if isTokenCredType(oldType) && oldHash != "" && (oldType != c.Type || oldHash != c.SecretHash) {
		st.emit("idx/cred_hash", string(oldType)+"/"+oldHash, true)
	}
	if isTokenCredType(c.Type) && c.SecretHash != "" {
		st.emit("idx/cred_hash", string(c.Type)+"/"+c.SecretHash, false)
	}
	return nil
}

func (st *State) GetCredential(realmID, id string) (domainid.Credential, error) {
	if strings.TrimSpace(realmID) == "" || strings.TrimSpace(id) == "" {
		return domainid.Credential{}, domain.ErrNotFound
	}
	c, ok := st.Credentials[id]
	if !ok || c.RealmID != realmID {
		return domainid.Credential{}, domain.ErrNotFound
	}
	return c.Clone(), nil
}

func (st *State) GetCredentialBySecretHash(credType domainid.CredentialType, secretHash string) (domainid.Credential, error) {
	if !isTokenCredType(credType) || secretHash == "" {
		return domainid.Credential{}, domain.ErrNotFound
	}
	for _, c := range st.Credentials {
		if c.Type == credType && c.SecretHash == secretHash {
			return c.Clone(), nil
		}
	}
	return domainid.Credential{}, domain.ErrNotFound
}

func (st *State) ListCredentials(realmID, accountID string, credType domainid.CredentialType) []domainid.Credential {
	if strings.TrimSpace(realmID) == "" {
		return []domainid.Credential{}
	}
	var out []domainid.Credential
	for _, c := range st.Credentials {
		if c.RealmID != realmID {
			continue
		}
		if accountID != "" && c.AccountID != accountID {
			continue
		}
		if credType != "" && c.Type != credType {
			continue
		}
		out = append(out, c.Clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (st *State) UpdateCredential(c domainid.Credential) error {
	if strings.TrimSpace(c.RealmID) == "" || strings.TrimSpace(c.ID) == "" {
		return domain.ErrNotFound
	}
	existing, ok := st.Credentials[c.ID]
	if !ok || existing.RealmID != c.RealmID {
		return domain.ErrNotFound
	}
	if c.Type == "" {
		c.Type = existing.Type
	}
	if isTokenCredType(c.Type) && c.SecretHash != "" {
		for _, other := range st.Credentials {
			if other.ID != c.ID && other.Type == c.Type && other.SecretHash == c.SecretHash {
				return domain.ErrConflict
			}
		}
	}
	c.CreatedAt = existing.CreatedAt
	st.cowCredentials()
	st.Credentials[c.ID] = c.Clone()
	st.emit("credentials", c.ID, false)
	if isTokenCredType(existing.Type) && existing.SecretHash != "" && (existing.Type != c.Type || existing.SecretHash != c.SecretHash) {
		st.emit("idx/cred_hash", string(existing.Type)+"/"+existing.SecretHash, true)
	}
	if isTokenCredType(c.Type) && c.SecretHash != "" {
		st.emit("idx/cred_hash", string(c.Type)+"/"+c.SecretHash, false)
	}
	return nil
}

func (st *State) TouchCredentialUsage(id string, at, cutoff time.Time) {
	c, ok := st.Credentials[id]
	if !ok || c.RevokedAt != nil || (c.ExpiresAt != nil && !at.Before(*c.ExpiresAt)) {
		return
	}
	if c.LastUsedAt == nil || c.LastUsedAt.Before(cutoff) {
		ts := at.UTC()
		c.LastUsedAt = &ts
		st.cowCredentials()
		st.Credentials[id] = c
		st.emit("credentials", id, false)
	}
}

func (st *State) RevokeCredential(realmID, id string) error {
	if strings.TrimSpace(realmID) == "" || strings.TrimSpace(id) == "" {
		return domain.ErrNotFound
	}
	c, ok := st.Credentials[id]
	if !ok || c.RealmID != realmID {
		return domain.ErrNotFound
	}
	now := time.Now().UTC()
	c.RevokedAt = &now
	st.cowCredentials()
	st.Credentials[id] = c
	st.emit("credentials", id, false)
	return nil
}

func (st *State) DeleteCredential(realmID, id string) error {
	if strings.TrimSpace(realmID) == "" || strings.TrimSpace(id) == "" {
		return domain.ErrNotFound
	}
	c, ok := st.Credentials[id]
	if !ok || c.RealmID != realmID {
		return domain.ErrNotFound
	}
	st.cowCredentials()
	delete(st.Credentials, id)
	st.emit("credentials", id, true)
	if isTokenCredType(c.Type) && c.SecretHash != "" {
		st.emit("idx/cred_hash", string(c.Type)+"/"+c.SecretHash, true)
	}
	return nil
}
