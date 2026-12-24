package memstate

import (
	"sort"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
)

func (st *State) CreateSession(sess domainid.Session) error {
	if _, exists := st.Sessions[sess.ID]; exists {
		return domain.ErrConflict
	}
	for _, other := range st.Sessions {
		if other.TokenHash == sess.TokenHash {
			return domain.ErrConflict
		}
	}
	if sess.CreatedAt.IsZero() {
		sess.CreatedAt = time.Now().UTC()
	}
	st.cowSessions()
	st.Sessions[sess.ID] = sess.Clone()
	st.emit("sessions", sess.ID, false)
	if sess.TokenHash != "" {
		st.emit("idx/session_token", sess.TokenHash, false)
	}
	return nil
}

func (st *State) GetSession(realmID, id string) (domainid.Session, error) {
	if strings.TrimSpace(realmID) == "" || strings.TrimSpace(id) == "" {
		return domainid.Session{}, domain.ErrNotFound
	}
	sess, ok := st.Sessions[id]
	if !ok || sess.RealmID != realmID {
		return domainid.Session{}, domain.ErrNotFound
	}
	return sess.Clone(), nil
}

func (st *State) GetSessionByTokenHash(tokenHash string) (domainid.Session, error) {
	if tokenHash == "" {
		return domainid.Session{}, domain.ErrNotFound
	}
	for _, sess := range st.Sessions {
		if sess.TokenHash == tokenHash {
			return sess.Clone(), nil
		}
	}
	return domainid.Session{}, domain.ErrNotFound
}

func (st *State) ListAccountSessions(realmID, accountID string) []domainid.Session {
	if strings.TrimSpace(realmID) == "" {
		return []domainid.Session{}
	}
	var out []domainid.Session
	for _, sess := range st.Sessions {
		if sess.RealmID != realmID {
			continue
		}
		if accountID != "" && sess.AccountID != accountID {
			continue
		}
		out = append(out, sess.Clone())
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (st *State) TouchSession(id string, at, cutoff time.Time) {
	sess, ok := st.Sessions[id]
	if !ok || sess.RevokedAt != nil || !at.Before(sess.ExpiresAt) {
		return
	}
	if sess.LastSeenAt == nil || sess.LastSeenAt.Before(cutoff) {
		ts := at.UTC()
		sess.LastSeenAt = &ts
		st.cowSessions()
		st.Sessions[id] = sess
		st.emit("sessions", id, false)
	}
}

func (st *State) RevokeSession(realmID, id string) error {
	if strings.TrimSpace(realmID) == "" || strings.TrimSpace(id) == "" {
		return domain.ErrNotFound
	}
	sess, ok := st.Sessions[id]
	if !ok || sess.RealmID != realmID {
		return domain.ErrNotFound
	}
	now := time.Now().UTC()
	sess.RevokedAt = &now
	st.cowSessions()
	st.Sessions[id] = sess
	st.emit("sessions", id, false)
	return nil
}

func (st *State) RevokeAllAccountSessions(realmID, accountID string) {
	now := time.Now().UTC()
	for id, sess := range st.Sessions {
		if sess.RealmID == realmID && sess.AccountID == accountID && sess.RevokedAt == nil {
			st.cowSessions()
			sess.RevokedAt = &now
			st.Sessions[id] = sess
			st.emit("sessions", id, false)
		}
	}
}

func (st *State) PruneExpiredSessions(before time.Time) {
	for id, sess := range st.Sessions {
		if sess.ExpiresAt.Before(before) {
			st.cowSessions()
			delete(st.Sessions, id)
			st.emit("sessions", id, true)
			if sess.TokenHash != "" {
				st.emit("idx/session_token", sess.TokenHash, true)
			}
		}
	}
}
