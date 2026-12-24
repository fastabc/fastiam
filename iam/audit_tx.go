package iam

import (
	"context"

	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/store"
)

// Keep only events appended in the successful transaction attempt. Never invoke
// a sink inside a transaction: sinks may read the committed state themselves.
type auditedTx struct {
	store.Store
	events []domainaudit.Event
}

func (tx *auditedTx) AppendAudit(ctx context.Context, event domainaudit.Event) error {
	if err := tx.Store.AppendAudit(ctx, event); err != nil {
		return err
	}
	tx.events = append(tx.events, event)
	return nil
}

func (s *AuthService) withAuditTx(ctx context.Context, fn func(store.Store) error) error {
	_, err := s.runAuditTx(ctx, fn, false)
	return err
}

func (s *AuthService) withAuditPolicyTx(ctx context.Context, fn func(store.Store) error) (int64, error) {
	return s.runAuditTx(ctx, fn, true)
}

func (s *AuthService) runAuditTx(ctx context.Context, fn func(store.Store) error, policy bool) (int64, error) {
	var events []domainaudit.Event
	run := func(st store.Store) error {
		tx := &auditedTx{Store: st}
		err := fn(tx)
		events = tx.events
		return err
	}
	var version int64
	var err error
	if policy {
		version, err = s.store.WithPolicyTx(ctx, run)
	} else {
		err = s.store.WithTx(ctx, run)
	}
	if err == nil {
		for _, ev := range events {
			s.audit.NotifySinks(ctx, ev)
		}
	}
	return version, err
}
