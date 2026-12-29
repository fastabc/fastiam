package memory

import (
	"context"
	"time"

	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/internal/memstate"
	"github.com/fastabc/fastkit/pagex"
)

func (s *Store) AppendAudit(ctx context.Context, ev domainaudit.Event) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.AppendAudit(ev) })
}

func (s *Store) PageAudits(ctx context.Context, f store.AuditEventFilter) (pagex.Page[domainaudit.Event], error) {
	if err := ctx.Err(); err != nil {
		return pagex.Page[domainaudit.Event]{}, err
	}
	return s.readState().PageAudits(f), nil
}

func (s *Store) PruneAudits(ctx context.Context, before time.Time) (int64, error) {
	var n int64
	err := s.mutate(ctx, false, func(st *memstate.State) error {
		n = st.PruneAudits(before)
		return nil
	})
	return n, err
}

func (s *Store) AppendLoginEvent(ctx context.Context, ev domainaudit.LoginEvent) error {
	return s.mutate(ctx, false, func(st *memstate.State) error { return st.AppendLoginEvent(ev) })
}

func (s *Store) PageLoginEvents(ctx context.Context, f store.LoginEventFilter) (pagex.Page[domainaudit.LoginEvent], error) {
	if err := ctx.Err(); err != nil {
		return pagex.Page[domainaudit.LoginEvent]{}, err
	}
	return s.readState().PageLoginEvents(f), nil
}

func (s *Store) PruneLoginEvents(ctx context.Context, before time.Time) (int64, error) {
	var n int64
	err := s.mutate(ctx, false, func(st *memstate.State) error {
		n = st.PruneLoginEvents(before)
		return nil
	})
	return n, err
}
