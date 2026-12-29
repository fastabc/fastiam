package memstate

import (
	"sort"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/pagex"
)

func (st *State) CreateInvitation(inv domainid.Invitation) error {
	if _, exists := st.Invitations[inv.ID]; exists {
		return domain.ErrConflict
	}
	for _, other := range st.Invitations {
		if other.TokenHash == inv.TokenHash {
			return domain.ErrConflict
		}
	}
	if inv.IssuedAt.IsZero() {
		inv.IssuedAt = time.Now().UTC()
	}
	if inv.Status == "" {
		inv.Status = domainid.InvitationPending
	}
	st.cowInvitations()
	st.Invitations[inv.ID] = inv.Clone()
	st.emit("invitations", inv.ID, false)
	return nil
}

func (st *State) GetInvitation(realmID, id string) (domainid.Invitation, error) {
	if strings.TrimSpace(realmID) == "" || strings.TrimSpace(id) == "" {
		return domainid.Invitation{}, domain.ErrNotFound
	}
	inv, ok := st.Invitations[id]
	if !ok || inv.RealmID != realmID {
		return domainid.Invitation{}, domain.ErrNotFound
	}
	return inv.Clone(), nil
}

func (st *State) GetInvitationByTokenHash(tokenHash string) (domainid.Invitation, error) {
	if tokenHash == "" {
		return domainid.Invitation{}, domain.ErrNotFound
	}
	for _, inv := range st.Invitations {
		if inv.TokenHash == tokenHash {
			return inv.Clone(), nil
		}
	}
	return domainid.Invitation{}, domain.ErrNotFound
}

func (st *State) PageInvitations(f store.InvitationFilter, now time.Time) pagex.Page[domainid.Invitation] {
	var list []domainid.Invitation
	for _, inv := range st.Invitations {
		if f.RealmID != "" && inv.RealmID != f.RealmID {
			continue
		}
		if f.ScopeID != "" && inv.ScopeID != f.ScopeID {
			continue
		}
		if f.AccountID != "" && inv.AccountID != f.AccountID {
			continue
		}
		effStatus := inv.StatusAt(now)
		if f.Status != "" && effStatus != f.Status {
			continue
		}
		cp := inv.Clone()
		cp.Status = effStatus
		list = append(list, cp)
	}
	sort.Slice(list, func(i, j int) bool {
		if !list[i].IssuedAt.Equal(list[j].IssuedAt) {
			return list[i].IssuedAt.After(list[j].IssuedAt)
		}
		return list[i].ID < list[j].ID
	})
	items, total := SlicePage(list, f.Limit, f.Offset)
	p := pagex.NewPage(items)
	p.Total = total
	p.Limit = f.Limit
	p.Offset = max(0, f.Offset)
	return p
}

func (st *State) pendingInvitation(inv domainid.Invitation, now time.Time) (domainid.Invitation, error) {
	cur, ok := st.Invitations[inv.ID]
	if !ok || cur.RealmID != inv.RealmID {
		return domainid.Invitation{}, domain.ErrNotFound
	}
	if cur.StatusAt(now) != domainid.InvitationPending || cur.RevokedAt != nil || cur.TokenHash != inv.TokenHash ||
		cur.UsedCount != inv.UsedCount || cur.MaxUses != inv.MaxUses || cur.UsedCount >= cur.MaxUses {
		return domainid.Invitation{}, domain.ErrConflict
	}
	return cur, nil
}

func (st *State) ConsumeInvitation(inv domainid.Invitation, now time.Time) error {
	cur, err := st.pendingInvitation(inv, now)
	if err != nil {
		return err
	}
	cur.UsedCount++
	if cur.UsedCount >= cur.MaxUses {
		cur.Status = domainid.InvitationAccepted
	}
	st.cowInvitations()
	st.Invitations[inv.ID] = cur
	st.emit("invitations", inv.ID, false)
	return nil
}

func (st *State) RevokeInvitation(inv domainid.Invitation, now time.Time) error {
	cur, err := st.pendingInvitation(inv, now)
	if err != nil {
		return err
	}
	ts := now.UTC()
	cur.Status = domainid.InvitationRevoked
	cur.RevokedAt = &ts
	st.cowInvitations()
	st.Invitations[inv.ID] = cur
	st.emit("invitations", inv.ID, false)
	return nil
}

func (st *State) RevokePendingAccountInvitations(realmID, accountID, email string, now time.Time) int64 {
	realmID = strings.TrimSpace(realmID)
	accountID = strings.TrimSpace(accountID)
	normEmail := strings.ToLower(strings.TrimSpace(email))
	if realmID == "" || (accountID == "" && normEmail == "") {
		return 0
	}
	ts := now.UTC()
	var n int64
	for id, inv := range st.Invitations {
		if inv.RealmID != realmID || inv.Status != domainid.InvitationPending || inv.RevokedAt != nil || !inv.ExpiresAt.After(ts) {
			continue
		}
		if (accountID != "" && inv.AccountID == accountID) || (normEmail != "" && inv.AccountID == "" && strings.EqualFold(inv.Email, normEmail)) {
			st.cowInvitations()
			inv.Status = domainid.InvitationRevoked
			inv.RevokedAt = &ts
			st.Invitations[id] = inv
			st.emit("invitations", id, false)
			n++
		}
	}
	return n
}

func (st *State) PruneExpiredInvitations(before time.Time) int64 {
	var n int64
	for id, inv := range st.Invitations {
		if inv.ExpiresAt.Before(before) {
			st.cowInvitations()
			delete(st.Invitations, id)
			st.emit("invitations", id, true)
			n++
		}
	}
	return n
}
