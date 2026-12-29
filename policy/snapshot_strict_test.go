package policy

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
)

const strictPermission = "orders:items.read"

type fixedPolicyTx struct {
	snapshotBenchData
	revision  int64
	readRev   atomic.Int64
	builds    atomic.Int64
	onVersion func()
	onBuild   func(context.Context) error
	actor     domainid.Account
}

func newFixedPolicyTx(ver int64, allows bool) *fixedPolicyTx {
	const realm = domainid.SystemRealmID
	const root = authz.RootScopeID
	t := &fixedPolicyTx{
		revision: ver,
		actor: domainid.Account{
			RealmID: realm, ID: "alice", AdminState: domainid.AccountAdminEnabled,
		},
		snapshotBenchData: snapshotBenchData{
			realms: []domainid.Realm{{ID: realm, RootScopeID: root, Enabled: true, System: true, Boundary: []string{"*"}}},
			scopes: []authz.ScopeNode{{ID: root, Path: "/" + root}},
			roles: []authz.PolicyRole{
				{ID: "reader", ScopeID: root, SystemRealmOnly: true, Rules: map[string]authz.Effect{strictPermission: authz.EffectAllow}},
			},
		},
	}
	if allows {
		t.bindings = []authz.PolicyBinding{
			{ID: "binding", RealmID: realm, ScopeID: root, SubjectType: authz.SubjectTypeAccount, SubjectID: t.actor.ID, RoleID: "reader"},
		}
	}
	return t
}

func (t *fixedPolicyTx) PolicyVersion(context.Context) (int64, error) {
	t.readRev.Add(1)
	if t.onVersion != nil {
		t.onVersion()
	}
	return t.revision, nil
}

func (t *fixedPolicyTx) ListRealms(ctx context.Context) ([]domainid.Realm, error) {
	t.builds.Add(1)
	if t.onBuild != nil {
		if err := t.onBuild(ctx); err != nil {
			return nil, err
		}
	}
	return t.realms, nil
}

func (t *fixedPolicyTx) GetAccount(context.Context, string, string) (domainid.Account, error) {
	return t.actor, nil
}

func (t *fixedPolicyTx) WithSnapshot(ctx context.Context, fn func(storage.Store) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(t)
}

func strictPolicyReq() authz.PolicyRequest {
	return authz.PolicyRequest{
		Principal: domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: "alice"},
		Target:    authz.EvalTarget{ScopeID: authz.RootScopeID}, Permission: strictPermission,
	}
}

func TestCompiledPolicyMustMatchObservedRevision(t *testing.T) {
	old, latest := newFixedPolicyTx(7, false), newFixedPolicyTx(8, true)
	e := NewEngine(latest, nil)
	reqs := []authz.PolicyRequest{strictPolicyReq()}

	if _, rev, err := e.EvaluateBatchOnSnapshot(t.Context(), latest, reqs); err != nil || rev != 8 {
		t.Fatalf("new snapshot: revision=%d err=%v", rev, err)
	}
	// A read transaction opened before the new revision sees the old policy.
	// The latest cache is not authorized to add a permission in this view.
	decisions, rev, err := e.EvaluateBatchOnSnapshot(t.Context(), old, reqs)
	if err != nil || rev != 7 || len(decisions) != 1 || decisions[0].Allowed {
		t.Fatalf("old snapshot picked up newer policy: revision=%d decisions=%+v err=%v", rev, decisions, err)
	}
	if got := e.CachedVersion(); got != 8 {
		t.Fatalf("an older read regressed the published version: %d", got)
	}

	// Cache reuse skips compiling, never the authoritative revision read.
	if ok, err := e.Check(t.Context(), reqs[0]); err != nil || !ok || latest.readRev.Load() != 2 || latest.builds.Load() != 1 {
		t.Fatalf("warm strict Check: allowed=%v err=%v revision_reads=%d builds=%d", ok, err, latest.readRev.Load(), latest.builds.Load())
	}
}

func TestActiveWritePolicyDoesNotReadOrPublishSharedCache(t *testing.T) {
	committed := newFixedPolicyTx(7, false)
	e := NewEngine(committed, nil)
	req := strictPolicyReq()
	writing := newFixedPolicyTx(8, true)
	if ok, err := e.Check(t.Context(), req); err != nil || ok {
		t.Fatalf("committed check: allowed=%v err=%v", ok, err)
	}
	dirty, rev, err := e.evaluateBatch(t.Context(), writing, false, true, []authz.PolicyRequest{req})
	if err != nil || rev != 8 || len(dirty) != 1 || !dirty[0].Allowed {
		t.Fatalf("write snapshot: rev=%d decisions=%+v err=%v", rev, dirty, err)
	}
	// Before any writes, a cold transaction may build its base snapshot
	// privately. That computation must never make an active tx the publisher.
	e.cache.Store(nil)
	if _, _, err := e.loadSnapshotForTxObserved(t.Context(), committed, 7); err != nil {
		t.Fatal(err)
	}
	if got := e.CachedVersion(); got != 0 {
		t.Fatalf("active write context populated the shared cache: %d", got)
	}
}

func TestSnapshotWaiterRetriesAfterSameRevisionLeaderCancels(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	leaderCtx, stopLeader := context.WithCancel(ctx)
	defer stopLeader()
	leader, peer := newFixedPolicyTx(12, true), newFixedPolicyTx(12, true)
	entered, seenRev := make(chan struct{}), make(chan struct{})
	leader.onBuild = func(c context.Context) error {
		close(entered)
		<-c.Done()
		return errors.New("driver discarded the transaction")
	}
	peer.onVersion = func() { close(seenRev) }

	e := NewEngine(nil, nil)
	req := []authz.PolicyRequest{strictPolicyReq()}
	leaderResult, peerResult := make(chan error, 1), make(chan error, 1)
	go func() {
		_, _, err := e.EvaluateBatchOnSnapshot(leaderCtx, leader, req)
		leaderResult <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("leader did not start")
	}
	go func() {
		decs, rev, err := e.EvaluateBatchOnSnapshot(ctx, peer, req)
		if err == nil && (rev != 12 || len(decs) != 1 || !decs[0].Allowed) {
			err = errors.New("peer returned a wrong revision or decision")
		}
		peerResult <- err
	}()
	select {
	case <-seenRev:
	case <-ctx.Done():
		t.Fatal("peer did not read the authoritative version")
	}
	stopLeader()
	select {
	case err := <-leaderResult:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("leader should stop with cancellation, got %v", err)
		}
	case <-ctx.Done():
		t.Fatal("leader never released its build")
	}
	select {
	case err := <-peerResult:
		if err != nil || peer.builds.Load() != 1 || e.CachedVersion() != 12 {
			t.Fatalf("peer did not publish a clean replacement: err=%v builds=%d version=%d", err, peer.builds.Load(), e.CachedVersion())
		}
	case <-ctx.Done():
		t.Fatal("peer blocked on canceled leader")
	}
}

func TestOlderSnapshotBuildDoesNotHoldNewerRevision(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	older, newer := newFixedPolicyTx(21, false), newFixedPolicyTx(22, true)
	ready, release := make(chan struct{}), make(chan struct{})
	releaseOld := sync.OnceFunc(func() { close(release) })
	defer releaseOld()
	older.onBuild = func(ctx context.Context) error {
		close(ready)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-release:
			return nil
		}
	}

	e := NewEngine(nil, nil)
	done := make(chan error, 1)
	go func() {
		_, _, err := e.loadSnapshotObserved(ctx, older, true)
		done <- err
	}()
	select {
	case <-ready:
	case <-ctx.Done():
		t.Fatal("older snapshot did not start")
	}
	if snap, _, err := e.loadSnapshotObserved(ctx, newer, true); err != nil || snap == nil || snap.version != 22 {
		t.Fatalf("newer snapshot blocked by a different revision: snapshot=%v err=%v", snap, err)
	}
	if got := e.CachedVersion(); got != 22 {
		t.Fatalf("newer snapshot not cached: %d", got)
	}
	// Let the old build drain after the newer cache hit, then check it did
	// not replace the shared version. No write was involved.
	releaseOld()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("older snapshot should complete without publication: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("older snapshot goroutine was not released")
	}
	if got := e.CachedVersion(); got != 22 {
		t.Fatalf("older snapshot replaced newer: %d", got)
	}
}

func TestSnapshotRegistryGenerationDoesNotJoinOlderBuild(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	old, current := newFixedPolicyTx(31, true), newFixedPolicyTx(31, true)
	entered, release := make(chan struct{}), make(chan struct{})
	releaseOld := sync.OnceFunc(func() { close(release) })
	defer releaseOld()
	old.onBuild = func(ctx context.Context) error {
		close(entered)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-release:
			return nil
		}
	}
	reg := NewRegistry()
	e := NewEngine(nil, reg)
	completed := make(chan error, 1)
	go func() { _, _, err := e.loadSnapshotObserved(ctx, old, true); completed <- err }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("old build did not start")
	}
	reg.RegisterPlatformReservedResourcePrefixes("reports:admin.")
	snap, _, err := e.loadSnapshotObserved(ctx, current, true)
	if err != nil || snap == nil || snap.reservedVersion != reg.reservedRev() || current.builds.Load() != 1 {
		t.Fatalf("current registry build did not complete independently: builds=%d err=%v", current.builds.Load(), err)
	}
	releaseOld()
	select {
	case err := <-completed:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("old build did not finish")
	}
	if got := e.cache.Load(); got == nil || got.reservedVersion != reg.reservedRev() {
		t.Fatal("old build displaced newer registry generation")
	}
}
