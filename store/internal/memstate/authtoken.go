package memstate

import (
	"time"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
)

func (st *State) PutPasswordReset(reset domainid.PasswordReset) error {
	if reset.CreatedAt.IsZero() {
		reset.CreatedAt = time.Now().UTC()
	}
	st.cowPasswordResets()
	// Supersede prior reset tokens for the same account (matching store/gorm).
	for k, existing := range st.PasswordResets {
		if existing.RealmID == reset.RealmID && existing.AccountID == reset.AccountID {
			delete(st.PasswordResets, k)
			st.emit("password_resets", k, true)
		}
	}
	if _, exists := st.PasswordResets[reset.TokenHash]; exists {
		return domain.ErrConflict
	}
	st.PasswordResets[reset.TokenHash] = reset
	st.emit("password_resets", reset.TokenHash, false)
	return nil
}

func (st *State) ConsumePasswordReset(realmID, tokenHash string, now time.Time) (string, error) {
	r, ok := st.PasswordResets[tokenHash]
	if !ok || r.RealmID != realmID {
		return "", domain.ErrNotFound
	}
	st.cowPasswordResets()
	delete(st.PasswordResets, tokenHash)
	st.emit("password_resets", tokenHash, true)
	if !now.Before(r.ExpiresAt) {
		return "", domain.ErrNotFound
	}
	return r.AccountID, nil
}

func (st *State) DeletePasswordResets(realmID, accountID string) {
	for k, r := range st.PasswordResets {
		if r.RealmID == realmID && r.AccountID == accountID {
			st.cowPasswordResets()
			delete(st.PasswordResets, k)
			st.emit("password_resets", k, true)
		}
	}
}

func (st *State) CreateOAuthAuthCode(code domainid.OAuthAuthCode) error {
	if _, exists := st.AuthCodes[code.CodeHash]; exists {
		return domain.ErrConflict
	}
	if code.CreatedAt.IsZero() {
		code.CreatedAt = time.Now().UTC()
	}
	st.cowAuthCodes()
	st.AuthCodes[code.CodeHash] = code
	st.emit("auth_codes", code.CodeHash, false)
	return nil
}

func (st *State) ConsumeOAuthAuthCode(codeHash string, now time.Time) (domainid.OAuthAuthCode, error) {
	code, ok := st.AuthCodes[codeHash]
	if !ok {
		return domainid.OAuthAuthCode{}, domain.ErrNotFound
	}
	st.cowAuthCodes()
	delete(st.AuthCodes, codeHash)
	st.emit("auth_codes", codeHash, true)
	if !now.Before(code.ExpiresAt) {
		return domainid.OAuthAuthCode{}, domain.ErrNotFound
	}
	return code, nil
}

func (st *State) CreateOAuthAccessToken(tok domainid.OAuthAccessToken) error {
	if _, exists := st.AccessTokens[tok.TokenHash]; exists {
		return domain.ErrConflict
	}
	if tok.CreatedAt.IsZero() {
		tok.CreatedAt = time.Now().UTC()
	}
	st.cowAccessTokens()
	st.AccessTokens[tok.TokenHash] = tok.Clone()
	st.emit("access_tokens", tok.TokenHash, false)
	return nil
}

func (st *State) GetOAuthAccessToken(tokenHash string) (domainid.OAuthAccessToken, error) {
	tok, ok := st.AccessTokens[tokenHash]
	if !ok {
		return domainid.OAuthAccessToken{}, domain.ErrNotFound
	}
	return tok.Clone(), nil
}

func (st *State) RevokeOAuthAccessToken(tokenHash string) error {
	tok, ok := st.AccessTokens[tokenHash]
	if !ok {
		return domain.ErrNotFound
	}
	now := time.Now().UTC()
	tok.RevokedAt = &now
	st.cowAccessTokens()
	st.AccessTokens[tokenHash] = tok
	st.emit("access_tokens", tokenHash, false)
	return nil
}

func (st *State) RevokeAccountAuthTokens(realmID, accountID string) int64 {
	now := time.Now().UTC()
	var n int64
	for k, r := range st.PasswordResets {
		if r.RealmID == realmID && r.AccountID == accountID {
			st.cowPasswordResets()
			delete(st.PasswordResets, k)
			st.emit("password_resets", k, true)
			n++
		}
	}
	for k, c := range st.AuthCodes {
		if c.RealmID == realmID && c.AccountID == accountID {
			st.cowAuthCodes()
			delete(st.AuthCodes, k)
			st.emit("auth_codes", k, true)
			n++
		}
	}
	for k, t := range st.AccessTokens {
		if t.RealmID == realmID && t.AccountID == accountID && t.RevokedAt == nil {
			st.cowAccessTokens()
			t.RevokedAt = &now
			st.AccessTokens[k] = t
			st.emit("access_tokens", k, false)
			n++
		}
	}
	return n
}

func (st *State) PruneExpiredAuthTokens(before time.Time) int64 {
	var n int64
	for k, r := range st.PasswordResets {
		if r.ExpiresAt.Before(before) {
			st.cowPasswordResets()
			delete(st.PasswordResets, k)
			st.emit("password_resets", k, true)
			n++
		}
	}
	for k, c := range st.AuthCodes {
		if c.ExpiresAt.Before(before) {
			st.cowAuthCodes()
			delete(st.AuthCodes, k)
			st.emit("auth_codes", k, true)
			n++
		}
	}
	for k, t := range st.AccessTokens {
		if t.ExpiresAt.Before(before) {
			st.cowAccessTokens()
			delete(st.AccessTokens, k)
			st.emit("access_tokens", k, true)
			n++
		}
	}
	return n
}
