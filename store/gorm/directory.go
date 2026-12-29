package gormstore

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/pagex"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func (s *Store) runDBTx(ctx context.Context, fn func(*gorm.DB) error) error {
	if s.transaction {
		if !s.writeTx {
			return errSnapshotWrite
		}
		if err := fn(s.db.WithContext(ctx)); err != nil {
			return err
		}
		return ctx.Err()
	}
	return s.db.WithContext(ctx).Transaction(func(db *gorm.DB) error {
		if err := fn(db); err != nil {
			return err
		}
		return ctx.Err()
	})
}

func (s *Store) checkAffected(res *gorm.DB) error {
	if res.Error != nil {
		return s.mapErr(res.Error)
	}
	if res.RowsAffected == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Store) byRealmAndID(db *gorm.DB, realmID, id string) *gorm.DB {
	return db.Where("realm_id = ? AND id = ?", realmID, id)
}

func insertGroupMembers(db *gorm.DB, groupID string, memberIDs []string, now time.Time) error {
	if len(memberIDs) == 0 {
		return nil
	}
	rows := make([]groupMemberModel, 0, len(memberIDs))
	seen := make(map[string]struct{}, len(memberIDs))
	for _, mid := range memberIDs {
		if _, dup := seen[mid]; dup {
			continue
		}
		seen[mid] = struct{}{}
		rows = append(rows, groupMemberModel{GroupID: groupID, AccountID: mid, CreatedAt: now})
	}
	return db.Clauses(clause.OnConflict{DoNothing: true}).CreateInBatches(&rows, 200).Error
}

// --- Accounts ---

func (s *Store) CreateAccount(ctx context.Context, a domainid.Account) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	a.Email, a.Username = strings.ToLower(strings.TrimSpace(a.Email)), strings.ToLower(strings.TrimSpace(a.Username))
	if a.Kind == "" {
		a.Kind = domainid.AccountKindHuman
	}
	a.AdminState = a.EffectiveAdminState()
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	a.UpdatedAt = a.CreatedAt
	m := accountModel{
		ID: a.ID, RealmID: a.RealmID, Kind: string(a.Kind), Username: nullableString(a.Username), Email: a.Email,
		DisplayName: a.DisplayName, AvatarURL: a.AvatarURL, AdminState: string(a.AdminState),
		AttributesJSON: mustMarshal(a.Attributes, "{}"), LastLoginAt: a.LastLoginAt, LastLoginIP: a.LastLoginIP,
		LastLoginMethod: a.LastLoginMethod, FailedLoginAttempts: a.FailedLoginAttempts,
		LastLoginFailureAt: a.LastLoginFailureAt, LockedUntil: a.LockedUntil, ExpiresAt: a.ExpiresAt,
		CreatedAt: a.CreatedAt, UpdatedAt: a.UpdatedAt,
	}
	return s.mapErr(s.db.WithContext(ctx).Create(&m).Error)
}

func (s *Store) takeAccount(ctx context.Context, query string, args ...any) (domainid.Account, error) {
	var m accountModel
	if err := s.db.WithContext(ctx).Take(&m, append([]any{query}, args...)...).Error; err != nil {
		return domainid.Account{}, s.mapErr(err)
	}
	return toAccount(m)
}

func (s *Store) GetAccount(ctx context.Context, realmID, accountID string) (domainid.Account, error) {
	return s.takeAccount(ctx, "realm_id = ? AND id = ?", realmID, accountID)
}

func (s *Store) GetAccountByID(ctx context.Context, accountID string) (domainid.Account, error) {
	return s.takeAccount(ctx, "id = ?", accountID)
}

func (s *Store) GetAccountByEmail(ctx context.Context, realmID, email string) (domainid.Account, error) {
	norm := strings.ToLower(strings.TrimSpace(email))
	if norm == "" {
		return domainid.Account{}, domain.ErrNotFound
	}
	return s.takeAccount(ctx, "realm_id = ? AND email = ?", realmID, norm)
}

func (s *Store) GetAccountByUsername(ctx context.Context, realmID, username string) (domainid.Account, error) {
	norm := strings.ToLower(strings.TrimSpace(username))
	if norm == "" {
		return domainid.Account{}, domain.ErrNotFound
	}
	return s.takeAccount(ctx, "realm_id = ? AND username = ?", realmID, norm)
}

func (s *Store) LockAccountForLogin(ctx context.Context, realmID, identifier string) (domainid.Account, error) {
	if s.transaction && !s.writeTx {
		return domainid.Account{}, errSnapshotWrite
	}
	ident := strings.ToLower(strings.TrimSpace(identifier))
	if strings.TrimSpace(realmID) == "" || ident == "" {
		return domainid.Account{}, domain.ErrNotFound
	}
	db := s.db.WithContext(ctx)
	cond := "realm_id = ? AND (email = ? OR (username IS NOT NULL AND username = ?))"
	if s.dialect == SQLite && s.writeTx {
		if err := db.Model(&accountModel{}).Where(cond, realmID, ident, ident).UpdateColumn("id", gorm.Expr("id")).Error; err != nil {
			return domainid.Account{}, s.mapErr(err)
		}
	} else if s.dialect != SQLite {
		db = s.withRowUpdateLock(db)
	}
	var m accountModel
	if err := db.Take(&m, cond, realmID, ident, ident).Error; err != nil {
		return domainid.Account{}, s.mapErr(err)
	}
	return toAccount(m)
}

func (s *Store) PageAccounts(ctx context.Context, filter store.AccountFilter) (pagex.Page[domainid.Account], error) {
	if filter.IDs != nil && len(filter.IDs) == 0 {
		return makePage[domainid.Account](nil, 0, filter.Limit, filter.Offset), nil
	}
	q := s.db.WithContext(ctx).Model(&accountModel{})
	if filter.RealmID != "" {
		q = q.Where("realm_id = ?", filter.RealmID)
	}
	if filter.AdminState != "" {
		q = q.Where("admin_state = ?", filter.AdminState)
	}
	if filter.Kind != "" {
		q = q.Where("kind = ?", filter.Kind)
	}
	if len(filter.IDs) > 0 {
		q = whereChunkedIn(q, "id", filter.IDs)
	}
	if len(filter.ExcludeIDs) > 0 {
		q = whereChunkedNotIn(q, "id", filter.ExcludeIDs)
	}
	if now := filter.EligibleAt; now != nil {
		q = q.Where("admin_state = ? AND (expires_at IS NULL OR expires_at > ?) AND (locked_until IS NULL OR locked_until <= ?)", domainid.AccountAdminEnabled, *now, *now)
	}
	if search := strings.TrimSpace(filter.Search); search != "" {
		pat := searchPattern(search)
		if filter.DisplayOnly {
			q = q.Where("(LOWER(display_name) LIKE ? ESCAPE '!' OR (username IS NOT NULL AND username LIKE ? ESCAPE '!') OR LOWER(id) LIKE ? ESCAPE '!')", pat, pat, pat)
		} else {
			q = q.Where("(email LIKE ? ESCAPE '!' OR (username IS NOT NULL AND username LIKE ? ESCAPE '!') OR LOWER(display_name) LIKE ? ESCAPE '!' OR LOWER(id) LIKE ? ESCAPE '!')", pat, pat, pat, pat)
		}
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return pagex.Page[domainid.Account]{}, err
	}
	var models []accountModel
	if err := applyPage(q.Order("id ASC"), filter.Limit, filter.Offset).Find(&models).Error; err != nil {
		return pagex.Page[domainid.Account]{}, err
	}
	items := make([]domainid.Account, 0, len(models))
	for _, m := range models {
		acc, err := toAccount(m)
		if err != nil {
			return pagex.Page[domainid.Account]{}, err
		}
		items = append(items, acc)
	}
	return makePage(items, int(total), filter.Limit, filter.Offset), nil
}

func (s *Store) UpdateAccount(ctx context.Context, a domainid.Account) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	if strings.TrimSpace(a.RealmID) == "" || strings.TrimSpace(a.ID) == "" {
		return domain.ErrNotFound
	}
	a.Email, a.Username, a.UpdatedAt = strings.ToLower(strings.TrimSpace(a.Email)), strings.ToLower(strings.TrimSpace(a.Username)), time.Now().UTC()
	q := s.byRealmAndID(s.db.WithContext(ctx).Model(&accountModel{}), a.RealmID, a.ID)
	res := q.Updates(map[string]any{
		"kind": a.Kind, "username": nullableString(a.Username), "email": a.Email, "display_name": a.DisplayName,
		"avatar_url": a.AvatarURL, "admin_state": a.EffectiveAdminState(), "attributes_json": mustMarshal(a.Attributes, "{}"),
		"last_login_at": a.LastLoginAt, "last_login_ip": a.LastLoginIP, "last_login_method": a.LastLoginMethod,
		"failed_login_attempts": a.FailedLoginAttempts, "last_login_failure_at": a.LastLoginFailureAt,
		"locked_until": a.LockedUntil, "expires_at": a.ExpiresAt, "updated_at": a.UpdatedAt,
	})
	return s.checkAffectedOrExists(ctx, res, &accountModel{}, "realm_id = ? AND id = ?", a.RealmID, a.ID)
}

func (s *Store) SetAccountLastLogin(ctx context.Context, realmID, accountID string, at time.Time, ip, method string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	res := s.db.WithContext(ctx).Model(&accountModel{}).Where("realm_id = ? AND id = ?", realmID, accountID).Updates(map[string]any{
		"last_login_at": &at, "last_login_ip": ip, "last_login_method": method,
		"failed_login_attempts": 0, "last_login_failure_at": nil, "locked_until": nil, "updated_at": time.Now().UTC(),
	})
	return s.checkAffectedOrExists(ctx, res, &accountModel{}, "realm_id = ? AND id = ?", realmID, accountID)
}

func (s *Store) SetAccountLoginAttempts(ctx context.Context, realmID, accountID string, failures int, failedAt, lockUntil *time.Time) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	res := s.db.WithContext(ctx).Model(&accountModel{}).Where("realm_id = ? AND id = ?", realmID, accountID).Updates(map[string]any{
		"failed_login_attempts": failures, "last_login_failure_at": failedAt, "locked_until": lockUntil, "updated_at": time.Now().UTC(),
	})
	return s.checkAffectedOrExists(ctx, res, &accountModel{}, "realm_id = ? AND id = ?", realmID, accountID)
}

func (s *Store) DeleteAccount(ctx context.Context, realmID, accountID string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	err := s.runDBTx(ctx, func(db *gorm.DB) error {
		if err := s.checkAffected(db.Delete(&accountModel{}, "realm_id = ? AND id = ?", realmID, accountID)); err != nil {
			return err
		}
		if err := db.Where("account_id = ?", accountID).Delete(&groupMemberModel{}).Error; err != nil {
			return err
		}
		for _, model := range []any{&credentialModel{}, &sessionModel{}, &authTokenModel{}, &externalIdentityModel{}, &invitationModel{}} {
			if err := db.Where("realm_id = ? AND account_id = ?", realmID, accountID).Delete(model).Error; err != nil {
				return err
			}
		}
		for _, model := range []any{&policyBindingModel{}, &resourceGrantModel{}} {
			if err := db.Where("realm_id = ? AND subject_type = ? AND subject_id = ?", realmID, authz.SubjectTypeAccount, accountID).Delete(model).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		s.markPolicyDirty()
	}
	return err
}

// --- Password Resets ---

func (s *Store) PutPasswordReset(ctx context.Context, reset domainid.PasswordReset) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	if reset.CreatedAt.IsZero() {
		reset.CreatedAt = time.Now().UTC()
	}
	return s.runDBTx(ctx, func(db *gorm.DB) error {
		if err := db.Where("realm_id = ? AND account_id = ? AND kind = ?", reset.RealmID, reset.AccountID, authTokenKindPasswordReset).Delete(&authTokenModel{}).Error; err != nil {
			return err
		}
		m := authTokenModel{
			TokenHash: reset.TokenHash, Kind: authTokenKindPasswordReset, RealmID: reset.RealmID,
			AccountID: reset.AccountID, PayloadJSON: "{}", ExpiresAt: reset.ExpiresAt, CreatedAt: reset.CreatedAt,
		}
		return s.mapErr(db.Create(&m).Error)
	})
}

func (s *Store) ConsumePasswordReset(ctx context.Context, realmID, tokenHash string, now time.Time) (string, error) {
	if err := s.checkWrite(); err != nil {
		return "", err
	}
	var accountID string
	err := s.runDBTx(ctx, func(db *gorm.DB) error {
		const cond = "realm_id = ? AND token_hash = ? AND kind = ? AND expires_at > ?"
		var m authTokenModel
		if err := db.Take(&m, cond, realmID, tokenHash, authTokenKindPasswordReset, now).Error; err != nil {
			return s.mapErr(err)
		}
		res := db.Where(cond, realmID, tokenHash, authTokenKindPasswordReset, now).Delete(&authTokenModel{})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return domain.ErrNotFound
		}
		accountID = m.AccountID
		return nil
	})
	if err != nil {
		return "", err
	}
	return accountID, nil
}

func (s *Store) DeletePasswordResets(ctx context.Context, realmID, accountID string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	return s.db.WithContext(ctx).Where("realm_id = ? AND account_id = ? AND kind = ?", realmID, accountID, authTokenKindPasswordReset).Delete(&authTokenModel{}).Error
}

// --- Groups ---

func (s *Store) CreateGroup(ctx context.Context, g domainid.Group) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	now := time.Now().UTC()
	if g.CreatedAt.IsZero() {
		g.CreatedAt = now
	}
	g.UpdatedAt = g.CreatedAt
	err := s.runDBTx(ctx, func(db *gorm.DB) error {
		m := groupModel{
			ID: g.ID, RealmID: g.RealmID, ScopeID: g.ScopeID, ParentID: g.ParentID,
			Name: g.Name, Description: g.Description, CreatedAt: g.CreatedAt, UpdatedAt: g.UpdatedAt,
		}
		if err := db.Create(&m).Error; err != nil {
			return s.mapErr(err)
		}
		return insertGroupMembers(db, g.ID, g.MemberIDs, now)
	})
	if err == nil {
		s.markPolicyDirty()
	}
	return err
}

func (s *Store) GetGroup(ctx context.Context, realmID, groupID string) (domainid.Group, error) {
	var m groupModel
	if err := s.byRealmAndID(s.db.WithContext(ctx), realmID, groupID).Take(&m).Error; err != nil {
		return domainid.Group{}, s.mapErr(err)
	}
	groups, err := s.groupsWithMembers(ctx, []groupModel{m})
	if err != nil {
		return domainid.Group{}, err
	}
	return groups[0], nil
}

func (s *Store) ListGroups(ctx context.Context, filter store.GroupFilter) ([]domainid.Group, error) {
	q := s.db.WithContext(ctx).Model(&groupModel{})
	if filter.RealmID != "" {
		q = q.Where("realm_id = ?", filter.RealmID)
	}
	if filter.ScopeID != "" {
		q = q.Where("scope_id = ?", filter.ScopeID)
	}
	if search := strings.TrimSpace(filter.Search); search != "" {
		pat := searchPattern(search)
		q = q.Where("(LOWER(name) LIKE ? ESCAPE '!' OR LOWER(description) LIKE ? ESCAPE '!' OR LOWER(id) LIKE ? ESCAPE '!')", pat, pat, pat)
	}
	var models []groupModel
	if err := q.Order("id ASC").Find(&models).Error; err != nil {
		return nil, err
	}
	return s.groupsWithMembers(ctx, models)
}

func (s *Store) groupsWithMembers(ctx context.Context, rows []groupModel) ([]domainid.Group, error) {
	out := make([]domainid.Group, 0, len(rows))
	for batch := range slices.Chunk(rows, 500) {
		ids := make([]string, 0, len(batch))
		for _, g := range batch {
			ids = append(ids, g.ID)
		}
		var members []groupMemberModel
		if err := s.db.WithContext(ctx).Where("group_id IN ?", ids).Order("group_id ASC, account_id ASC").Find(&members).Error; err != nil {
			return nil, err
		}
		byGroup := make(map[string][]string, len(batch))
		for _, m := range members {
			byGroup[m.GroupID] = append(byGroup[m.GroupID], m.AccountID)
		}
		for _, m := range batch {
			out = append(out, domainid.Group{
				ID: m.ID, RealmID: m.RealmID, ScopeID: m.ScopeID, ParentID: m.ParentID,
				Name: m.Name, Description: m.Description, MemberIDs: byGroup[m.ID], CreatedAt: m.CreatedAt, UpdatedAt: m.UpdatedAt,
			})
		}
	}
	return out, nil
}

func (s *Store) UpdateGroup(ctx context.Context, g domainid.Group) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	now := time.Now().UTC()
	err := s.runDBTx(ctx, func(db *gorm.DB) error {
		if err := s.byRealmAndID(db.Model(&groupModel{}), g.RealmID, g.ID).Updates(map[string]any{
			"scope_id": g.ScopeID, "parent_id": g.ParentID, "name": g.Name, "description": g.Description, "updated_at": now,
		}).Error; err != nil {
			return s.mapErr(err)
		}
		var existing groupModel
		if err := s.byRealmAndID(db, g.RealmID, g.ID).Take(&existing).Error; err != nil {
			return s.mapErr(err)
		}
		if g.MemberIDs != nil {
			if err := db.Delete(&groupMemberModel{}, "group_id = ?", g.ID).Error; err != nil {
				return err
			}
			return insertGroupMembers(db, g.ID, g.MemberIDs, now)
		}
		return nil
	})
	if err == nil {
		s.markPolicyDirty()
	}
	return err
}

func (s *Store) DeleteGroup(ctx context.Context, realmID, groupID string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	err := s.runDBTx(ctx, func(db *gorm.DB) error {
		var group groupModel
		if err := s.withRowUpdateLock(s.byRealmAndID(db, realmID, groupID)).Select("id", "realm_id").Take(&group).Error; err != nil {
			return s.mapErr(err)
		}
		const subject = "realm_id = ? AND subject_type = ? AND subject_id = ?"
		checks := []struct {
			model any
			err   error
			cond  string
			args  []any
		}{
			{&groupModel{}, store.ErrGroupHasChildren, "realm_id = ? AND parent_id = ?", []any{group.RealmID, group.ID}},
			{&policyBindingModel{}, store.ErrGroupHasBindings, subject, []any{group.RealmID, authz.SubjectTypeGroup, group.ID}},
			{&resourceGrantModel{}, store.ErrGroupHasGrants, subject, []any{group.RealmID, authz.SubjectTypeGroup, group.ID}},
		}
		for _, c := range checks {
			ref, err := hasReference(db, c.model, c.cond, c.args...)
			if err != nil {
				return err
			}
			if ref {
				return c.err
			}
		}
		if err := s.checkAffected(db.Delete(&groupModel{}, "realm_id = ? AND id = ?", group.RealmID, group.ID)); err != nil {
			return err
		}
		return db.Delete(&groupMemberModel{}, "group_id = ?", groupID).Error
	})
	if err == nil {
		s.markPolicyDirty()
	}
	return err
}

func (s *Store) AddGroupMember(ctx context.Context, realmID, groupID, accountID string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	err := s.runDBTx(ctx, func(db *gorm.DB) error {
		var g groupModel
		if err := s.byRealmAndID(db, realmID, groupID).Take(&g).Error; err != nil {
			return s.mapErr(err)
		}
		mem := groupMemberModel{GroupID: groupID, AccountID: accountID, CreatedAt: time.Now().UTC()}
		return db.Clauses(clause.OnConflict{DoNothing: true}).Create(&mem).Error
	})
	if err == nil {
		s.markPolicyDirty()
	}
	return err
}

func (s *Store) RemoveGroupMember(ctx context.Context, realmID, groupID, accountID string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	err := s.runDBTx(ctx, func(db *gorm.DB) error {
		var g groupModel
		if err := s.byRealmAndID(db, realmID, groupID).Take(&g).Error; err != nil {
			return s.mapErr(err)
		}
		return s.checkAffected(db.Delete(&groupMemberModel{}, "group_id = ? AND account_id = ?", groupID, accountID))
	})
	if err == nil {
		s.markPolicyDirty()
	}
	return err
}

func (s *Store) ListGroupMemberIDs(ctx context.Context, realmID, groupID string) ([]string, error) {
	var g groupModel
	if err := s.byRealmAndID(s.db.WithContext(ctx), realmID, groupID).Take(&g).Error; err != nil {
		return nil, s.mapErr(err)
	}
	var ids []string
	if err := s.db.WithContext(ctx).Model(&groupMemberModel{}).Where("group_id = ?", groupID).Order("account_id ASC").Pluck("account_id", &ids).Error; err != nil {
		return nil, err
	}
	return ids, nil
}
