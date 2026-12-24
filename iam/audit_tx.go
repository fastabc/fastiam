package iam

import (
	"context"

	"github.com/fastabc/fastiam/audit"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	domainid "github.com/fastabc/fastiam/domain/identity"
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
	return runAuditedTx(ctx, s.store, s.audit, fn, policy)
}

func runAuditedTx(ctx context.Context, st store.Store, aud *audit.Recorder, fn func(store.Store) error, policy bool) (int64, error) {
	var events []domainaudit.Event
	run := func(s store.Store) error {
		tx := &auditedTx{Store: s}
		err := fn(tx)
		events = tx.events
		return err
	}
	var version int64
	var err error
	if policy {
		version, err = st.WithPolicyTx(ctx, run)
	} else {
		err = st.WithTx(ctx, run)
	}
	if err == nil && aud != nil {
		for _, ev := range events {
			aud.NotifySinks(ctx, ev)
		}
	}
	return version, err
}

func auditActorFromContext(ctx context.Context, fallbackID string) (actorID, actorName string) {
	if p, ok := domainid.PrincipalFrom(ctx); ok && p.AccountID != "" {
		return p.AccountID, p.DisplayName
	}
	return fallbackID, ""
}
