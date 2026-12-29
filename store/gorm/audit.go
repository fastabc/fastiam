package gormstore

import (
	"context"
	"strings"
	"time"

	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/pagex"
)

func (s *Store) AppendAudit(ctx context.Context, ev domainaudit.Event) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC()
	}
	m := auditEventModel(ev)
	return s.mapErr(s.db.WithContext(ctx).Create(&m).Error)
}

func (s *Store) PageAudits(ctx context.Context, filter store.AuditEventFilter) (pagex.Page[domainaudit.Event], error) {
	if filter.ScopeIDs != nil && len(filter.ScopeIDs) == 0 {
		return makePage[domainaudit.Event](nil, 0, filter.Limit, filter.Offset), nil
	}
	q := s.db.WithContext(ctx).Model(&auditEventModel{})
	if filter.RealmID != "" {
		q = q.Where("realm_id = ?", filter.RealmID)
	}
	if filter.ScopeID != "" {
		q = q.Where("scope_id = ?", filter.ScopeID)
	}
	if len(filter.ScopeIDs) > 0 {
		q = whereChunkedIn(q, "scope_id", filter.ScopeIDs)
	}
	if filter.ResourceType != "" {
		q = q.Where("resource_type = ?", filter.ResourceType)
	}
	if filter.ResourceID != "" {
		q = q.Where("resource_id = ?", filter.ResourceID)
	}
	if filter.ActorID != "" {
		q = q.Where("actor_id = ?", filter.ActorID)
	}
	if filter.Action != "" {
		q = q.Where("action = ?", filter.Action)
	}
	if filter.IP != "" {
		q = q.Where("ip = ?", filter.IP)
	}
	if filter.Result != "" {
		q = q.Where("result = ?", filter.Result)
	}
	if filter.Since != nil {
		q = q.Where("occurred_at >= ?", *filter.Since)
	}
	if filter.Until != nil {
		q = q.Where("occurred_at <= ?", *filter.Until)
	}
	if search := strings.TrimSpace(filter.Search); search != "" {
		pat := searchPattern(search)
		q = q.Where("(LOWER(actor_name) LIKE ? ESCAPE '!' OR LOWER(actor_id) LIKE ? ESCAPE '!' OR LOWER(action) LIKE ? ESCAPE '!' OR LOWER(target) LIKE ? ESCAPE '!' OR LOWER(ip) LIKE ? ESCAPE '!')", pat, pat, pat, pat, pat)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return pagex.Page[domainaudit.Event]{}, err
	}
	var models []auditEventModel
	if err := applyPage(q.Order("occurred_at DESC, id DESC"), filter.Limit, filter.Offset).Find(&models).Error; err != nil {
		return pagex.Page[domainaudit.Event]{}, err
	}
	items := make([]domainaudit.Event, 0, len(models))
	for _, m := range models {
		items = append(items, domainaudit.Event(m))
	}
	return makePage(items, int(total), filter.Limit, filter.Offset), nil
}

func (s *Store) PruneAudits(ctx context.Context, before time.Time) (int64, error) {
	if err := s.checkWrite(); err != nil {
		return 0, err
	}
	return s.pruneBefore(ctx, &auditEventModel{}, "id", "occurred_at", before)
}

// --- LoginEventStore ---

func (s *Store) AppendLoginEvent(ctx context.Context, ev domainaudit.LoginEvent) error {
	if err := s.checkWrite(); err != nil {
		return err
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC()
	}
	m := loginEventModel(ev)
	return s.mapErr(s.db.WithContext(ctx).Create(&m).Error)
}

func (s *Store) PageLoginEvents(ctx context.Context, filter store.LoginEventFilter) (pagex.Page[domainaudit.LoginEvent], error) {
	q := s.db.WithContext(ctx).Model(&loginEventModel{})
	if filter.RealmID != "" {
		q = q.Where("realm_id = ?", filter.RealmID)
	}
	if filter.AccountID != "" {
		q = q.Where("account_id = ?", filter.AccountID)
	}
	if filter.IP != "" {
		q = q.Where("ip = ?", filter.IP)
	}
	if filter.Method != "" {
		q = q.Where("method = ?", filter.Method)
	}
	if filter.Result != "" {
		q = q.Where("result = ?", filter.Result)
	}
	if filter.Since != nil {
		q = q.Where("occurred_at >= ?", *filter.Since)
	}
	if filter.Until != nil {
		q = q.Where("occurred_at <= ?", *filter.Until)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return pagex.Page[domainaudit.LoginEvent]{}, err
	}
	var models []loginEventModel
	if err := applyPage(q.Order("occurred_at DESC, id DESC"), filter.Limit, filter.Offset).Find(&models).Error; err != nil {
		return pagex.Page[domainaudit.LoginEvent]{}, err
	}
	items := make([]domainaudit.LoginEvent, 0, len(models))
	for _, m := range models {
		items = append(items, domainaudit.LoginEvent(m))
	}
	return makePage(items, int(total), filter.Limit, filter.Offset), nil
}

func (s *Store) PruneLoginEvents(ctx context.Context, before time.Time) (int64, error) {
	if err := s.checkWrite(); err != nil {
		return 0, err
	}
	return s.pruneBefore(ctx, &loginEventModel{}, "id", "occurred_at", before)
}
