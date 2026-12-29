package audit_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastiam/audit"
	"github.com/fastabc/fastiam/store/memory"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
)

func TestAuditRecorder(t *testing.T) {
	ctx := context.Background()
	st := memory.New()

	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	now := t0
	rec := audit.NewRecorder(st).WithNow(func() time.Time { return now })

	metaCtx := domain.WithRequestMeta(ctx, domain.RequestMeta{
		IP:        "203.0.113.10",
		HTTPS:     true,
		UserAgent: "Mozilla/5.0\x00\r\nBadAgent",
		RequestID: "req_abc",
	})

	// Record operational event inheriting IP & RequestID from reqmeta.
	if err := rec.Record(metaCtx, domainaudit.Input{
		RealmID:      domainid.SystemRealmID,
		ActorID:      "acc_admin",
		ActorName:    "Admin",
		ScopeID:      authz.RootScopeID,
		ResourceType: "realm",
		ResourceID:   "customers",
		Action:       "realm.create",
		Target:       "customers",
		Before:       map[string]any{"enabled": false},
		After:        map[string]any{"enabled": true},
	}); err != nil {
		t.Fatalf("Record failed: %v", err)
	}

	// RecordOnTx writes inside a storage transaction and rolls back on error.
	now = t0.Add(time.Second)
	if err := st.WithTx(ctx, func(tx storage.Store) error {
		return rec.RecordOnTx(metaCtx, tx, domainaudit.Input{
			RealmID: domainid.SystemRealmID,
			ActorID: "acc_admin",
			ScopeID: authz.RootScopeID,
			Action:  "tx.commit",
			Target:  "obj1",
		})
	}); err != nil {
		t.Fatalf("RecordOnTx failed: %v", err)
	}

	// Advance clock by 40 days and record a recent event.
	now = t0.Add(40 * 24 * time.Hour)
	if err := rec.Record(ctx, domainaudit.Input{
		RealmID: domainid.SystemRealmID,
		ActorID: "acc_admin",
		ScopeID: authz.RootScopeID,
		Action:  "recent.op",
		IP:      "10.0.0.5:443",
		Result:  domainaudit.OutcomeDenied,
	}); err != nil {
		t.Fatal(err)
	}

	page, err := rec.Page(ctx, storage.AuditEventFilter{RealmID: domainid.SystemRealmID})
	if err != nil || page.Total != 3 {
		t.Fatalf("expected 3 audit events, got total=%d err=%v", page.Total, err)
	}
	if page.Items[0].IP != "10.0.0.5" || page.Items[0].Result != domainaudit.OutcomeDenied {
		t.Fatalf("unexpected newest audit event: %+v", page.Items[0])
	}
	if page.Items[2].RequestID != "req_abc" || page.Items[2].IP != "203.0.113.10" || !strings.Contains(page.Items[2].AfterJSON, `"enabled":true`) {
		t.Fatalf("unexpected inherited audit event: %+v", page.Items[2])
	}

	// Login events via unified Recorder.
	now = t0
	if err := rec.AppendLoginEvent(metaCtx, domainaudit.LoginEventInput{
		RealmID:    domainid.SystemRealmID,
		AccountID:  "acc_admin",
		SessionID:  "sess_1",
		Identifier: "admin@example.test",
		Method:     "password",
		Result:     domainaudit.LoginOutcomeSuccess,
	}); err != nil {
		t.Fatalf("AppendLoginEvent failed: %v", err)
	}

	now = t0.Add(40 * 24 * time.Hour)
	if err := rec.AppendLoginEvent(metaCtx, domainaudit.LoginEventInput{
		RealmID:       domainid.SystemRealmID,
		Identifier:    "admin@example.test",
		Method:        "password",
		Result:        domainaudit.LoginOutcomeFailure,
		FailureReason: "invalid_password",
	}); err != nil {
		t.Fatalf("AppendLoginEvent failure entry failed: %v", err)
	}

	lp, err := rec.PageLoginEvents(ctx, storage.LoginEventFilter{RealmID: domainid.SystemRealmID})
	if err != nil || lp.Total != 2 {
		t.Fatalf("expected 2 login events, got total=%d err=%v", lp.Total, err)
	}
	if strings.ContainsAny(lp.Items[0].UserAgent, "\x00\r\n") {
		t.Fatalf("control characters leaked into UserAgent: %q", lp.Items[0].UserAgent)
	}

	// Retention pruning drops events older than 30 days while keeping recent ones.
	now = t0.Add(40 * 24 * time.Hour)
	audPruned, loginPruned, err := rec.PruneRetention(ctx, 30*24*time.Hour, 30*24*time.Hour)
	if err != nil {
		t.Fatalf("PruneRetention failed: %v", err)
	}
	if audPruned != 2 || loginPruned != 1 {
		t.Fatalf("PruneRetention = (%d, %d), want (2, 1)", audPruned, loginPruned)
	}

	// CleanUserAgent truncates safely on UTF-8 rune boundaries.
	longUA := strings.Repeat("中", 100) // 300 bytes
	cleaned := audit.CleanUserAgent(longUA)
	if len(cleaned) > 256 || len(cleaned)%3 != 0 {
		t.Fatalf("unsafe UTF-8 truncation: len=%d", len(cleaned))
	}

	// Cover direct Prune, PruneLoginEvents, PageLoginEvents, and nil safety.
	if p, err := rec.PageLoginEvents(ctx, storage.LoginEventFilter{}); err != nil || p.Total != 1 {
		t.Fatalf("PageLoginEvents: total=%d err=%v", p.Total, err)
	}
	if n, err := rec.Prune(ctx, t0.Add(100*24*time.Hour)); err != nil || n != 1 {
		t.Fatalf("Prune: n=%d err=%v", n, err)
	}
	if n, err := rec.PruneLoginEvents(ctx, t0.Add(100*24*time.Hour)); err != nil || n != 1 {
		t.Fatalf("PruneLoginEvents: n=%d err=%v", n, err)
	}
	var nilRec *audit.Recorder
	if err := nilRec.Record(ctx, domainaudit.Input{}); err != nil {
		t.Fatal(err)
	}
	if p, err := nilRec.Page(ctx, storage.AuditEventFilter{}); err != nil || p.Total != 0 {
		t.Fatal(err)
	}
	if err := nilRec.AppendLoginEvent(ctx, domainaudit.LoginEventInput{}); err != nil {
		t.Fatal(err)
	}
	if p, err := nilRec.PageLoginEvents(ctx, storage.LoginEventFilter{}); err != nil || p.Total != 0 {
		t.Fatal(err)
	}
}

type testSink struct {
	events []domainaudit.Event
}

func (s *testSink) OnAuditEvent(_ context.Context, ev domainaudit.Event) {
	s.events = append(s.events, ev)
}

func TestAuditSinkPostCommitBehavior(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	rec := audit.NewRecorder(st)
	sink := &testSink{}
	rec.AddSink(sink)

	// Direct Record invokes sink upon persistence.
	if err := rec.Record(ctx, domainaudit.Input{
		RealmID: domainid.SystemRealmID,
		ScopeID: authz.RootScopeID,
		Action:  "direct.op",
	}); err != nil {
		t.Fatalf("Record: %v", err)
	}
	if len(sink.events) != 1 || sink.events[0].Action != "direct.op" {
		t.Fatalf("expected 1 sink event after Record, got %+v", sink.events)
	}

	// RecordOnTx does NOT invoke sink until caller invokes NotifySinks post-commit.
	var ev domainaudit.Event
	if err := st.WithTx(ctx, func(tx storage.Store) error {
		var err error
		ev, err = rec.RecordOnTxEvent(ctx, tx, domainaudit.Input{
			RealmID: domainid.SystemRealmID,
			ScopeID: authz.RootScopeID,
			Action:  "tx.op",
		})
		return err
	}); err != nil {
		t.Fatalf("WithTx: %v", err)
	}
	if len(sink.events) != 1 {
		t.Fatalf("sink should not fire before NotifySinks, got %d events", len(sink.events))
	}
	rec.NotifySinks(ctx, ev)
	if len(sink.events) != 2 || sink.events[1].Action != "tx.op" {
		t.Fatalf("expected tx.op after NotifySinks, got %+v", sink.events)
	}
}

type panickingSink struct{}

func (panickingSink) OnAuditEvent(context.Context, domainaudit.Event) {
	panic("boom from broken audit sink")
}

func TestAuditSinkPanicIsolation(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	rec := audit.NewRecorder(st)
	healthy := &testSink{}
	rec.AddSink(panickingSink{})
	rec.AddSink(healthy)

	if err := rec.Record(ctx, domainaudit.Input{
		RealmID: domainid.SystemRealmID,
		ScopeID: authz.RootScopeID,
		Action:  "sink.panic.test",
	}); err != nil {
		t.Fatalf("Record returned error: %v", err)
	}
	if len(healthy.events) != 1 || healthy.events[0].Action != "sink.panic.test" {
		t.Fatalf("healthy sink missed event after panic: %+v", healthy.events)
	}
}

func TestRecordFromContextActorAttribution(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	if err := st.CreateRealm(ctx, domainid.Realm{ID: domainid.SystemRealmID, RootScopeID: authz.RootScopeID, System: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateRealm(ctx, domainid.Realm{ID: "customers", RootScopeID: authz.RootScopeID}); err != nil {
		t.Fatal(err)
	}
	for _, acc := range []domainid.Account{
		{ID: "admin", RealmID: domainid.SystemRealmID, Email: "admin@example.test", DisplayName: "System Admin"},
		{ID: "customer", RealmID: "customers", Email: "customer@example.test", DisplayName: "Customer"},
	} {
		if err := st.CreateAccount(ctx, acc); err != nil {
			t.Fatal(err)
		}
	}
	rec := audit.NewRecorder(st)
	actorCtx := domainid.WithPrincipal(ctx, domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: "admin"})
	for _, tc := range []struct{ action, actor, explicitName, wantActor, wantName string }{
		{"inherited", "", "", "admin", "System Admin"},
		{"explicit", "customer", "", "customer", "Customer"},
		{"explicit-name", "customer", "Custom Name", "customer", "Custom Name"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			if err := rec.RecordFromContext(actorCtx, domainaudit.Input{RealmID: "customers", ActorID: tc.actor, ActorName: tc.explicitName, Action: tc.action}); err != nil {
				t.Fatal(err)
			}
			page, err := rec.Page(ctx, storage.AuditEventFilter{RealmID: "customers", Action: tc.action})
			if err != nil || len(page.Items) != 1 {
				t.Fatalf("page=%+v err=%v", page, err)
			}
			ev := page.Items[0]
			if ev.ActorID != tc.wantActor || ev.ActorName != tc.wantName {
				t.Fatalf("actor=(%q,%q), want=(%q,%q)", ev.ActorID, ev.ActorName, tc.wantActor, tc.wantName)
			}
		})
	}
}

func TestRecordOnTxResolvesMissingActorName(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	if err := st.CreateRealm(ctx, domainid.Realm{ID: domainid.SystemRealmID, RootScopeID: authz.RootScopeID, System: true}); err != nil {
		t.Fatal(err)
	}
	for _, acc := range []domainid.Account{
		{ID: "acc_display", RealmID: domainid.SystemRealmID, Username: "u1", Email: "u1@example.test", DisplayName: "Admin User"},
		{ID: "acc_username", RealmID: domainid.SystemRealmID, Username: "ops-user", Email: "ops@example.test"},
		{ID: "acc_email", RealmID: domainid.SystemRealmID, Email: "mailonly@example.test"},
	} {
		if err := st.CreateAccount(ctx, acc); err != nil {
			t.Fatal(err)
		}
	}
	rec := audit.NewRecorder(st)
	for _, tc := range []struct{ action, actorID, wantName string }{
		{"logout.display", "acc_display", "Admin User"},
		{"logout.username", "acc_username", "ops-user"},
		{"logout.email", "acc_email", "mailonly@example.test"},
		{"logout.nonaccount", "anonymous", ""},
	} {
		ev, err := rec.RecordOnTxEvent(ctx, st, domainaudit.Input{
			RealmID: domainid.SystemRealmID,
			ScopeID: authz.RootScopeID,
			ActorID: tc.actorID,
			Action:  tc.action,
		})
		if err != nil {
			t.Fatalf("%s: %v", tc.action, err)
		}
		if ev.ActorName != tc.wantName {
			t.Fatalf("%s: ActorName=%q, want %q", tc.action, ev.ActorName, tc.wantName)
		}
	}
}

type auditOnlyTx struct{ storage.AuditStore }

type failDirStore struct {
	storage.Store
	err     error
	touched bool
}

func (f *failDirStore) GetAccount(context.Context, string, string) (domainid.Account, error) {
	f.touched = true
	return domainid.Account{}, f.err
}

func TestRecordOnTxNeverTouchesDirStoreAndCrossRealmFallback(t *testing.T) {
	ctx := t.Context()
	st := memory.New()
	if err := st.CreateRealm(ctx, domainid.Realm{ID: domainid.SystemRealmID, RootScopeID: authz.RootScopeID, System: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateRealm(ctx, domainid.Realm{ID: "biz", RootScopeID: authz.RootScopeID}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAccount(ctx, domainid.Account{ID: "sysadmin", RealmID: domainid.SystemRealmID, DisplayName: "Root Admin"}); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("tx db down")
	// 1. tx-only AuditStore must never call outer dirStore.
	outer := &failDirStore{Store: st, err: boom}
	rec := audit.NewRecorder(outer)
	ev, err := rec.RecordOnTxEvent(ctx, auditOnlyTx{AuditStore: st}, domainaudit.Input{RealmID: "biz", ActorID: "sysadmin", Action: "biz.op"})
	if err != nil {
		t.Fatalf("auditOnlyTx: %v", err)
	}
	if outer.touched {
		t.Fatal("resolveTxActorName must not call out-of-tx dirStore")
	}
	if ev.ActorName != "" {
		t.Fatalf("auditOnlyTx ActorName=%q, want empty", ev.ActorName)
	}
	// 2. Non-ErrNotFound error from tx DirectoryStore must propagate.
	if _, err := rec.RecordOnTxEvent(ctx, &failDirStore{Store: st, err: boom}, domainaudit.Input{RealmID: "biz", ActorID: "sysadmin", Action: "biz.op2"}); !errors.Is(err, boom) {
		t.Fatalf("expected db error propagation, got %v", err)
	}
	// 3. System-realm admin acting in business realm resolves display name.
	ev2, err := rec.RecordOnTxEvent(ctx, st, domainaudit.Input{RealmID: "biz", ActorID: "sysadmin", Action: "biz.op3"})
	if err != nil || ev2.ActorName != "Root Admin" {
		t.Fatalf("cross-realm actor_name=(%q, %v), want (Root Admin, nil)", ev2.ActorName, err)
	}
}
