package admin

import (
	"slices"
	"strings"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastkit/cryptox"
)

const maxBatchSize = 100

type batchFailure struct {
	ID    string `json:"id"`
	Code  string `json:"code"`
	Error string `json:"error"`
}

func dedupeNonEmpty(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func (c *request) batchAccounts() (any, error) {
	var in struct {
		Action     string   `json:"action"`
		AccountIDs []string `json:"account_ids"`
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	action := strings.ToLower(strings.TrimSpace(in.Action))
	if !slices.Contains([]string{"enable", "disable", "unlock", "delete"}, action) {
		return nil, invalidField("action", "must be enable, disable, unlock, or delete")
	}
	ids := dedupeNonEmpty(in.AccountIDs)
	if len(ids) == 0 || len(ids) > maxBatchSize {
		return nil, invalidField("account_ids", "must contain 1..100 account ids")
	}

	succeeded := make([]string, 0, len(ids))
	failed := []batchFailure{}
	for _, accID := range ids {
		var opErr error
		switch action {
		case "enable":
			a, err := c.tx.GetAccount(c.ctx, c.realm.ID, accID)
			if err != nil {
				opErr = err
			} else {
				a.AdminState = id.AccountAdminEnabled
				a.UpdatedAt = c.now
				opErr = c.tx.UpdateAccount(c.ctx, a)
			}
		case "disable":
			a, err := c.tx.GetAccount(c.ctx, c.realm.ID, accID)
			if err != nil {
				opErr = err
			} else if err := c.lastAdmin(a.ID, ""); err != nil {
				opErr = err
			} else {
				a.AdminState = id.AccountAdminDisabled
				a.UpdatedAt = c.now
				if err := c.tx.UpdateAccount(c.ctx, a); err != nil {
					opErr = err
				} else {
					opErr = c.tx.RevokeAllAccountSessions(c.ctx, c.realm.ID, a.ID)
				}
			}
		case "unlock":
			_, opErr = c.rt.Identity.UnlockAccountOnTx(c.ctx, c.tx, c.realm.ID, accID)
		case "delete":
			a, err := c.tx.GetAccount(c.ctx, c.realm.ID, accID)
			if err != nil {
				opErr = err
			} else if err := c.lastAdmin(a.ID, ""); err != nil {
				opErr = err
			} else if err := c.tx.RevokeAllAccountSessions(c.ctx, c.realm.ID, a.ID); err != nil {
				opErr = err
			} else {
				opErr = c.tx.DeleteAccount(c.ctx, c.realm.ID, a.ID)
			}
		}
		if opErr != nil {
			m := mapAdminError(opErr)
			failed = append(failed, batchFailure{ID: accID, Code: m.code, Error: m.msg})
			continue
		}
		succeeded = append(succeeded, accID)
	}
	c.event.ResourceID = strings.Join(succeeded, ",")
	return map[string]any{"succeeded": succeeded, "failed": failed}, nil
}

func (c *request) batchRevokeSessions() (any, error) {
	var in struct {
		SessionIDs     []string `json:"session_ids"`
		AccountID      string   `json:"account_id"`
		ExcludeCurrent bool     `json:"exclude_current"`
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	ids := dedupeNonEmpty(in.SessionIDs)
	accountID := strings.TrimSpace(in.AccountID)
	if len(ids) == 0 && accountID == "" {
		return nil, invalidField("session_ids", "session_ids or account_id is required")
	}
	if len(ids) > maxBatchSize*2 {
		return nil, invalidField("session_ids", "too many session ids")
	}

	revokedIDs := make([]string, 0, len(ids))
	failed := []batchFailure{}

	if accountID != "" {
		active, err := c.activeSessions(accountID)
		if err != nil {
			return nil, err
		}
		for _, s := range active {
			if in.ExcludeCurrent && s.ID == c.actor.SessionID && s.RealmID == c.actor.RealmID {
				continue
			}
			if err := c.tx.RevokeSession(c.ctx, c.realm.ID, s.ID); err != nil {
				m := mapAdminError(err)
				failed = append(failed, batchFailure{ID: s.ID, Code: m.code, Error: m.msg})
				continue
			}
			revokedIDs = append(revokedIDs, s.ID)
		}
	}

	seen := make(map[string]struct{}, len(revokedIDs))
	for _, sid := range revokedIDs {
		seen[sid] = struct{}{}
	}
	for _, sid := range ids {
		if _, dup := seen[sid]; dup {
			continue
		}
		if in.ExcludeCurrent && sid == c.actor.SessionID && c.realm.ID == c.actor.RealmID {
			continue
		}
		if err := c.tx.RevokeSession(c.ctx, c.realm.ID, sid); err != nil {
			m := mapAdminError(err)
			failed = append(failed, batchFailure{ID: sid, Code: m.code, Error: m.msg})
			continue
		}
		seen[sid] = struct{}{}
		revokedIDs = append(revokedIDs, sid)
	}
	c.event.ResourceID = strings.Join(revokedIDs, ",")
	return map[string]any{"revoked": len(revokedIDs), "session_ids": revokedIDs, "failed": failed}, nil
}

type batchBindingItem struct {
	assignment
	Role        string `json:"role_id"`
	Inheritable bool   `json:"inheritable"`
}

func (c *request) batchBindings() (any, error) {
	var in struct {
		Action     string             `json:"action"`
		Items      []batchBindingItem `json:"items"`
		BindingIDs []string           `json:"binding_ids"`
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	action := strings.ToLower(strings.TrimSpace(in.Action))
	if action == "delete" || (action == "" && len(in.BindingIDs) > 0 && len(in.Items) == 0) {
		return c.deleteBindingsBatch(in.BindingIDs)
	}
	if len(in.Items) == 0 || len(in.Items) > maxBatchSize {
		return nil, invalidField("items", "must contain 1..100 bindings")
	}
	enricher := newAssignmentEnricher(c)
	created := make([]bindingView, 0, len(in.Items))
	succeeded := make([]string, 0, len(in.Items))
	failed := []batchFailure{}
	for idx, item := range in.Items {
		if err := c.validateAssignment(item.assignment); err != nil {
			m := mapAdminError(err)
			failed = append(failed, batchFailure{ID: item.Subject + ":" + item.Role, Code: m.code, Error: m.msg})
			continue
		}
		b := authz.PolicyBinding{
			RealmID:     c.realm.ID,
			ScopeID:     item.Scope,
			SubjectID:   item.Subject,
			SubjectType: item.Type,
			RoleID:      item.Role,
			Inheritable: item.Inheritable,
			Reason:      item.Reason,
			ExpiresAt:   item.Expires,
			CreatedAt:   c.now,
		}
		if err := c.rt.Policy.ValidateBindingWrite(c.ctx, c.tx, c.actor, b); err != nil {
			m := mapAdminError(err)
			failed = append(failed, batchFailure{ID: item.Subject + ":" + item.Role, Code: m.code, Error: m.msg})
			continue
		}
		key, err := cryptox.RandomID("bnd")
		if err != nil {
			return nil, err
		}
		b.ID = key
		if err := c.tx.CreateBinding(c.ctx, b); err != nil {
			m := mapAdminError(err)
			failed = append(failed, batchFailure{ID: item.Subject + ":" + item.Role, Code: m.code, Error: m.msg})
			continue
		}
		_ = idx
		view, err := enricher.wrapBinding(b, false, false)
		if err != nil {
			return nil, err
		}
		created = append(created, view)
		succeeded = append(succeeded, b.ID)
	}
	c.event.ResourceID = strings.Join(succeeded, ",")
	return map[string]any{"created": created, "succeeded": succeeded, "failed": failed}, nil
}

func (c *request) batchDeleteBindings() (any, error) {
	var in struct {
		BindingIDs []string `json:"binding_ids"`
	}
	if err := c.decode(&in); err != nil {
		return nil, err
	}
	return c.deleteBindingsBatch(in.BindingIDs)
}

func (c *request) deleteBindingsBatch(rawIDs []string) (any, error) {
	ids := dedupeNonEmpty(rawIDs)
	if len(ids) == 0 || len(ids) > maxBatchSize {
		return nil, invalidField("binding_ids", "must contain 1..100 binding ids")
	}
	succeeded := make([]string, 0, len(ids))
	failed := []batchFailure{}
	for _, bid := range ids {
		b, err := c.tx.GetBinding(c.ctx, bid)
		if err != nil {
			m := mapAdminError(err)
			failed = append(failed, batchFailure{ID: bid, Code: m.code, Error: m.msg})
			continue
		}
		if b.RealmID != c.realm.ID {
			m := mapAdminError(iam.ErrForbidden)
			failed = append(failed, batchFailure{ID: bid, Code: m.code, Error: m.msg})
			continue
		}
		if err := c.at(b.ScopeID); err != nil {
			m := mapAdminError(err)
			failed = append(failed, batchFailure{ID: bid, Code: m.code, Error: m.msg})
			continue
		}
		if err := c.lastAdmin("", b.ID); err != nil {
			m := mapAdminError(err)
			failed = append(failed, batchFailure{ID: bid, Code: m.code, Error: m.msg})
			continue
		}
		if err := c.tx.DeleteBinding(c.ctx, b.ID); err != nil {
			m := mapAdminError(err)
			failed = append(failed, batchFailure{ID: bid, Code: m.code, Error: m.msg})
			continue
		}
		succeeded = append(succeeded, bid)
	}
	if len(succeeded) == 0 && len(failed) == 0 {
		return nil, domain.ErrInvalid
	}
	c.event.ResourceID = strings.Join(succeeded, ",")
	return map[string]any{"deleted": len(succeeded), "succeeded": succeeded, "failed": failed}, nil
}
