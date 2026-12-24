package iam

import (
	"context"
	"errors"
	"testing"

	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/memory"
)

type sinkCount int

func (n *sinkCount) OnAuditEvent(context.Context, domainaudit.Event) { *n++ }

func TestAuditSinkDropsEventsWhenTransactionAbortsAfterInsert(t *testing.T) {
	ctx := t.Context()
	st := memory.New()
	svc, err := NewAuthService(st, nil, AuthConfig{SigningSecret: []byte("0123456789abcdef0123456789abcdef")})
	if err != nil {
		t.Fatal(err)
	}
	var count sinkCount
	svc.Audit().AddSink(&count)
	reject := errors.New("rollback")
	for _, policy := range []bool{false, true} {
		_, err = svc.runAuditTx(ctx, func(tx store.Store) error {
			err := svc.audit.RecordOnTx(ctx, tx, domainaudit.Input{RealmID: "test", ActorID: "actor", Action: "test.change", Result: domainaudit.OutcomeSuccess})
			if err != nil {
				t.Fatal(err)
			}
			return reject
		}, policy)
		if !errors.Is(err, reject) || count != 0 {
			t.Fatalf("policy=%v count=%d error=%v", policy, count, err)
		}
	}
	page, err := svc.Audit().Page(ctx, store.AuditEventFilter{RealmID: "test", Limit: 10})
	if err != nil || len(page.Items) != 0 {
		t.Fatalf("audit row escaped rollback: %v, %v", page, err)
	}
}
