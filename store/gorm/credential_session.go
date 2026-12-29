package gormstore

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/pagex"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func credentialTokenLookupHash(credType domainid.CredentialType, secretHash string) *string {
	if (credType == domainid.CredentialTypePAT || credType == domainid.CredentialTypeServiceKey) && secretHash != "" {
		v := string(credType) + ":" + secretHash
		return &v
	}
	return nil
}

// --- CredentialStore ---

func newCredentialModel(c domainid.Credential) credentialModel {
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	return credentialModel{
		ID: c.ID, RealmID: c.RealmID, AccountID: c.AccountID, Type: string(c.Type), Name: c.Name,
		Prefix: c.Prefix, SecretHash: c.SecretHash, TokenLookupHash: credentialTokenLookupHash(c.Type, c.SecretHash),
		ScopeID: c.ScopeID, PermissionsJSON: mustMarshal(c.Permissions, "[]"),
		ExpiresAt: c.ExpiresAt, RevokedAt: c.RevokedAt, LastUsedAt: c.LastUsedAt, CreatedAt: c.CreatedAt,
	}
}

func (s *Store) CreateCredential(ctx context.Context, c domainid.Credential) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	m := newCredentialModel(c)
	return s.mapErr(s.db.WithContext(ctx).Create(&m).Error)
}

func (s *Store) UpsertCredential(ctx context.Context, c domainid.Credential) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	m := newCredentialModel(c)
	if !IsMySQLFamily(s.dialect) {
		return s.mapErr(s.db.WithContext(ctx).Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "id"}}, UpdateAll: true,
		}).Create(&m).Error)
	}
	// MySQL-family upsert cannot target the primary key independently of
	// secondary unique indexes. Insert with ordinary uniqueness enforcement;
	// on conflict, lock and update only the requested primary key.
	return s.runDBTx(ctx, func(db *gorm.DB) error {
		if err := s.mapErr(db.Create(&m).Error); !errors.Is(err, domain.ErrConflict) {
			return err
		}
		var existing credentialModel
		err := s.withRowUpdateLock(db).Select("id").Take(&existing, "id = ?", m.ID).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return domain.ErrConflict
		}
		if err != nil {
			return s.mapErr(err)
		}
		return s.mapErr(db.Model(&credentialModel{}).Where("id = ?", m.ID).
			Select("*").Omit("ID", "CreatedAt").Updates(&m).Error)
	})
}

func (s *Store) GetCredential(ctx context.Context, realmID, id string) (domainid.Credential, error) {
	if strings.TrimSpace(realmID) == "" || strings.TrimSpace(id) == "" {
		return domainid.Credential{}, domain.ErrNotFound
	}
	var m credentialModel
	q := s.byRealmAndID(s.db.WithContext(ctx), realmID, id)
	if s.writeTx {
		q = s.withRowUpdateLock(q)
	}
	if err := q.Take(&m).Error; err != nil {
		return domainid.Credential{}, s.mapErr(err)
	}
	return toCredential(m)
}

func (s *Store) GetCredentialBySecretHash(ctx context.Context, credType domainid.CredentialType, secretHash string) (domainid.Credential, error) {
	lookup := credentialTokenLookupHash(credType, secretHash)
	if lookup == nil {
		return domainid.Credential{}, domain.ErrNotFound
	}
	var m credentialModel
	if err := s.db.WithContext(ctx).Take(&m, "token_lookup_hash = ?", *lookup).Error; err != nil {
		return domainid.Credential{}, s.mapErr(err)
	}
	return toCredential(m)
}

func (s *Store) ListCredentials(ctx context.Context, realmID, accountID string, credType domainid.CredentialType) ([]domainid.Credential, error) {
	if strings.TrimSpace(realmID) == "" {
		return []domainid.Credential{}, nil
	}
	q := s.db.WithContext(ctx).Model(&credentialModel{}).Where("realm_id = ?", realmID)
	if accountID != "" {
		q = q.Where("account_id = ?", accountID)
	}
	if credType != "" {
		q = q.Where("type = ?", string(credType))
	}
	var models []credentialModel
	if err := q.Order("id ASC").Find(&models).Error; err != nil {
		return nil, err
	}
	out := make([]domainid.Credential, 0, len(models))
	for _, m := range models {
		c, err := toCredential(m)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func (s *Store) UpdateCredential(ctx context.Context, c domainid.Credential) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	if strings.TrimSpace(c.RealmID) == "" || strings.TrimSpace(c.ID) == "" {
		return domain.ErrNotFound
	}
	credType := c.Type
	if credType == "" {
		var existing credentialModel
		if err := s.byRealmAndID(s.db.WithContext(ctx), c.RealmID, c.ID).Take(&existing).Error; err != nil {
			return s.mapErr(err)
		}
		credType = domainid.CredentialType(existing.Type)
	}
	res := s.byRealmAndID(s.db.WithContext(ctx).Model(&credentialModel{}), c.RealmID, c.ID).Updates(map[string]any{
		"name": c.Name, "prefix": c.Prefix, "secret_hash": c.SecretHash,
		"token_lookup_hash": credentialTokenLookupHash(credType, c.SecretHash),
		"scope_id":          c.ScopeID, "permissions_json": mustMarshal(c.Permissions, "[]"),
		"expires_at": c.ExpiresAt, "revoked_at": c.RevokedAt, "last_used_at": c.LastUsedAt,
	})
	return s.checkAffectedOrExists(ctx, res, &credentialModel{}, "realm_id = ? AND id = ?", c.RealmID, c.ID)
}

func (s *Store) TouchCredentialUsage(ctx context.Context, id string, at, cutoff time.Time) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	return s.db.WithContext(ctx).Model(&credentialModel{}).
		Where("id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) AND (last_used_at IS NULL OR last_used_at < ?)", id, at, cutoff).
		UpdateColumn("last_used_at", at).Error
}

func (s *Store) RevokeCredential(ctx context.Context, realmID, id string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	if strings.TrimSpace(realmID) == "" || strings.TrimSpace(id) == "" {
		return domain.ErrNotFound
	}
	now := time.Now().UTC()
	res := s.byRealmAndID(s.db.WithContext(ctx).Model(&credentialModel{}), realmID, id).Update("revoked_at", &now)
	return s.checkAffectedOrExists(ctx, res, &credentialModel{}, "realm_id = ? AND id = ?", realmID, id)
}

func (s *Store) DeleteCredential(ctx context.Context, realmID, id string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	if strings.TrimSpace(realmID) == "" || strings.TrimSpace(id) == "" {
		return domain.ErrNotFound
	}
	return s.checkAffected(s.byRealmAndID(s.db.WithContext(ctx), realmID, id).Delete(&credentialModel{}))
}

// --- SessionStore ---

func (s *Store) CreateSession(ctx context.Context, sess domainid.Session) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	if sess.CreatedAt.IsZero() {
		sess.CreatedAt = time.Now().UTC()
	}
	m := sessionModel{
		ID: sess.ID, RealmID: sess.RealmID, AccountID: sess.AccountID, ClientID: sess.ClientID,
		BindingKey: strings.TrimSpace(sess.BindingKey), TokenHash: sess.TokenHash, IP: sess.IP, UserAgent: sess.UserAgent,
		LastSeenAt: sess.LastSeenAt, ExpiresAt: sess.ExpiresAt, RevokedAt: sess.RevokedAt, CreatedAt: sess.CreatedAt,
	}
	return s.mapErr(s.db.WithContext(ctx).Create(&m).Error)
}

func (s *Store) GetSession(ctx context.Context, realmID, id string) (domainid.Session, error) {
	if strings.TrimSpace(realmID) == "" || strings.TrimSpace(id) == "" {
		return domainid.Session{}, domain.ErrNotFound
	}
	var m sessionModel
	q := s.byRealmAndID(s.db.WithContext(ctx), realmID, id)
	if s.writeTx {
		q = s.withRowUpdateLock(q)
	}
	if err := q.Take(&m).Error; err != nil {
		return domainid.Session{}, s.mapErr(err)
	}
	return toSession(m), nil
}

func (s *Store) GetSessionByTokenHash(ctx context.Context, tokenHash string) (domainid.Session, error) {
	var m sessionModel
	if err := s.db.WithContext(ctx).Take(&m, "token_hash = ?", tokenHash).Error; err != nil {
		return domainid.Session{}, s.mapErr(err)
	}
	return toSession(m), nil
}

func (s *Store) ListAccountSessions(ctx context.Context, realmID, accountID string) ([]domainid.Session, error) {
	if strings.TrimSpace(realmID) == "" {
		return []domainid.Session{}, nil
	}
	q := s.db.WithContext(ctx).Model(&sessionModel{}).Where("realm_id = ?", realmID)
	if accountID != "" {
		q = q.Where("account_id = ?", accountID)
	}
	var models []sessionModel
	if err := q.Order("created_at DESC, id ASC").Find(&models).Error; err != nil {
		return nil, err
	}
	out := make([]domainid.Session, 0, len(models))
	for _, m := range models {
		out = append(out, toSession(m))
	}
	return out, nil
}

func (s *Store) TouchSession(ctx context.Context, id string, at, cutoff time.Time) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	return s.db.WithContext(ctx).Model(&sessionModel{}).
		Where("id = ? AND revoked_at IS NULL AND expires_at > ? AND (last_seen_at IS NULL OR last_seen_at < ?)", id, at, cutoff).
		UpdateColumn("last_seen_at", at).Error
}

func (s *Store) RevokeSession(ctx context.Context, realmID, id string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	if strings.TrimSpace(realmID) == "" || strings.TrimSpace(id) == "" {
		return domain.ErrNotFound
	}
	now := time.Now().UTC()
	res := s.byRealmAndID(s.db.WithContext(ctx).Model(&sessionModel{}), realmID, id).Update("revoked_at", &now)
	return s.checkAffectedOrExists(ctx, res, &sessionModel{}, "realm_id = ? AND id = ?", realmID, id)
}

func (s *Store) RevokeAllAccountSessions(ctx context.Context, realmID, accountID string) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	now := time.Now().UTC()
	return s.db.WithContext(ctx).Model(&sessionModel{}).
		Where("realm_id = ? AND account_id = ? AND revoked_at IS NULL", realmID, accountID).
		Update("revoked_at", &now).Error
}

func (s *Store) PruneExpiredSessions(ctx context.Context, before time.Time) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	_, err := s.pruneBefore(ctx, &sessionModel{}, "id", "expires_at", before)
	return err
}

func (s *Store) RevokeAccountAuthTokens(ctx context.Context, realmID, accountID string) (int64, error) {
	if err := s.checkWrite(); err != nil {
		return 0, err
	}
	var total int64
	err := s.runDBTx(ctx, func(db *gorm.DB) error {
		now := time.Now().UTC()
		delRes := db.
			Where("realm_id = ? AND account_id = ? AND kind IN ?", realmID, accountID, []string{authTokenKindPasswordReset, authTokenKindOAuthCode}).
			Delete(&authTokenModel{})
		if delRes.Error != nil {
			return delRes.Error
		}
		updRes := db.Model(&authTokenModel{}).
			Where("realm_id = ? AND account_id = ? AND kind = ? AND revoked_at IS NULL", realmID, accountID, authTokenKindOAuthToken).
			Update("revoked_at", &now)
		if updRes.Error != nil {
			return updRes.Error
		}
		total = delRes.RowsAffected + updRes.RowsAffected
		return nil
	})
	return total, err
}

func (s *Store) PruneExpiredAuthTokens(ctx context.Context, before time.Time) (int64, error) {
	if err := s.checkWrite(); err != nil {
		return 0, err
	}
	db := s.db.WithContext(ctx)
	var total int64
	for {
		var rows []struct {
			TokenHash string
			Kind      string
		}
		if err := db.Model(&authTokenModel{}).Select("token_hash", "kind").Where("expires_at < ?", before).Order("expires_at ASC").Limit(500).Find(&rows).Error; err != nil {
			return total, err
		}
		if len(rows) == 0 {
			return total, nil
		}
		byKind := make(map[string][]string, 3)
		for _, r := range rows {
			byKind[r.Kind] = append(byKind[r.Kind], r.TokenHash)
		}
		for kind, hashes := range byKind {
			res := db.Where("kind = ? AND token_hash IN ? AND expires_at < ?", kind, hashes, before).Delete(&authTokenModel{})
			if res.Error != nil {
				return total, res.Error
			}
			total += res.RowsAffected
		}
		if len(rows) < 500 {
			return total, nil
		}
	}
}

// --- InvitationStore ---

func (s *Store) CreateInvitation(ctx context.Context, inv domainid.Invitation) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	if inv.IssuedAt.IsZero() {
		inv.IssuedAt = time.Now().UTC()
	}
	if inv.Status == "" {
		inv.Status = domainid.InvitationPending
	}
	row := invitationModel(inv)
	return s.mapErr(s.db.WithContext(ctx).Create(&row).Error)
}

func (s *Store) GetInvitation(ctx context.Context, realmID, id string) (domainid.Invitation, error) {
	if strings.TrimSpace(realmID) == "" || strings.TrimSpace(id) == "" {
		return domainid.Invitation{}, domain.ErrNotFound
	}
	var row invitationModel
	if err := s.byRealmAndID(s.db.WithContext(ctx), realmID, id).Take(&row).Error; err != nil {
		return domainid.Invitation{}, s.mapErr(err)
	}
	return domainid.Invitation(row), nil
}

func (s *Store) GetInvitationByTokenHash(ctx context.Context, tokenHash string) (domainid.Invitation, error) {
	var row invitationModel
	if err := s.db.WithContext(ctx).Take(&row, "token_hash = ?", tokenHash).Error; err != nil {
		return domainid.Invitation{}, s.mapErr(err)
	}
	return domainid.Invitation(row), nil
}

func (s *Store) PageInvitations(ctx context.Context, filter store.InvitationFilter, now time.Time) (pagex.Page[domainid.Invitation], error) {
	q := s.db.WithContext(ctx).Model(&invitationModel{})
	if filter.RealmID != "" {
		q = q.Where("realm_id = ?", filter.RealmID)
	}
	if filter.ScopeID != "" {
		q = q.Where("scope_id = ?", filter.ScopeID)
	}
	if filter.AccountID != "" {
		q = q.Where("account_id = ?", filter.AccountID)
	}
	switch filter.Status {
	case domainid.InvitationPending:
		q = q.Where("status = ? AND expires_at > ?", domainid.InvitationPending, now)
	case domainid.InvitationExpired:
		q = q.Where("(status = ? OR (status = ? AND expires_at <= ?))", domainid.InvitationExpired, domainid.InvitationPending, now)
	case "":
	default:
		q = q.Where("status = ?", filter.Status)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return pagex.Page[domainid.Invitation]{}, err
	}
	var rows []invitationModel
	if err := applyPage(q.Order("issued_at DESC, id ASC"), filter.Limit, filter.Offset).Find(&rows).Error; err != nil {
		return pagex.Page[domainid.Invitation]{}, err
	}
	items := make([]domainid.Invitation, 0, len(rows))
	for _, row := range rows {
		v := domainid.Invitation(row)
		v.Status = v.StatusAt(now)
		items = append(items, v)
	}
	return makePage(items, int(total), filter.Limit, filter.Offset), nil
}

func (s *Store) pendingInvitationQuery(ctx context.Context, inv domainid.Invitation, now time.Time) *gorm.DB {
	return s.db.WithContext(ctx).Model(&invitationModel{}).
		Where("id = ? AND realm_id = ? AND token_hash = ? AND status = ? AND expires_at > ? AND revoked_at IS NULL",
			inv.ID, inv.RealmID, inv.TokenHash, domainid.InvitationPending, now).
		Where("used_count = ? AND max_uses = ? AND used_count < max_uses", inv.UsedCount, inv.MaxUses)
}

func (s *Store) invitationCASResult(ctx context.Context, res *gorm.DB, realmID, id string) error {
	if res.Error != nil {
		return s.mapErr(res.Error)
	}
	if res.RowsAffected > 0 {
		return nil
	}
	exists, err := hasReference(s.db.WithContext(ctx), &invitationModel{}, "id = ? AND realm_id = ?", id, realmID)
	if err != nil {
		return err
	}
	if exists {
		return domain.ErrConflict
	}
	return domain.ErrNotFound
}

func (s *Store) ConsumeInvitation(ctx context.Context, inv domainid.Invitation, now time.Time) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	status := domainid.InvitationPending
	if inv.UsedCount+1 == inv.MaxUses {
		status = domainid.InvitationAccepted
	}
	res := s.pendingInvitationQuery(ctx, inv, now).Updates(map[string]any{"used_count": inv.UsedCount + 1, "status": status})
	return s.invitationCASResult(ctx, res, inv.RealmID, inv.ID)
}

func (s *Store) RevokeInvitation(ctx context.Context, inv domainid.Invitation, now time.Time) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	res := s.pendingInvitationQuery(ctx, inv, now).Updates(map[string]any{"revoked_at": &now, "status": domainid.InvitationRevoked})
	return s.invitationCASResult(ctx, res, inv.RealmID, inv.ID)
}

func (s *Store) RevokePendingAccountInvitations(ctx context.Context, realmID, accountID, email string, now time.Time) (int64, error) {
	if err := s.checkWrite(); err != nil {
		return 0, err
	}
	realmID = strings.TrimSpace(realmID)
	accountID = strings.TrimSpace(accountID)
	normEmail := strings.ToLower(strings.TrimSpace(email))
	if realmID == "" || (accountID == "" && normEmail == "") {
		return 0, nil
	}
	q := s.db.WithContext(ctx).Model(&invitationModel{}).
		Where("realm_id = ? AND status = ? AND revoked_at IS NULL AND expires_at > ?", realmID, domainid.InvitationPending, now)
	switch {
	case accountID != "" && normEmail != "":
		q = q.Where("(account_id = ? OR (account_id = '' AND LOWER(email) = ?))", accountID, normEmail)
	case accountID != "":
		q = q.Where("account_id = ?", accountID)
	default:
		q = q.Where("account_id = '' AND LOWER(email) = ?", normEmail)
	}
	res := q.Updates(map[string]any{"revoked_at": &now, "status": domainid.InvitationRevoked})
	return res.RowsAffected, res.Error
}

func (s *Store) PruneExpiredInvitations(ctx context.Context, before time.Time) (int64, error) {
	if err := s.checkWrite(); err != nil {
		return 0, err
	}
	return s.pruneBefore(ctx, &invitationModel{}, "id", "expires_at", before)
}
