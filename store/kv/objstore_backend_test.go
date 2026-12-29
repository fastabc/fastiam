package kv_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/kv"
	"github.com/fastabc/fastiam/store/storetest"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/file"
	"github.com/fastabc/fastkit/objstore/memory"
)

func objectBackend(t *testing.T, st objstore.Store, scope, kind string) *kv.ObjectStoreBackend {
	t.Helper()
	b, err := kv.NewObjectStoreBackend(st, kv.ObjectStoreConfig{Scope: scope, Kind: kind})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestObjectStoreConformance(t *testing.T) {
	for _, name := range []string{"memory", "file"} {
		t.Run(name, func(t *testing.T) {
			storetest.Run(t, func(t *testing.T) store.Store {
				var objects interface {
					objstore.Store
					Close() error
				}
				if name == "file" {
					f, err := file.Open(filepath.Join(t.TempDir(), "wal"), file.Options{})
					if err != nil {
						t.Fatal(err)
					}
					objects = f
				} else {
					objects = memory.New()
				}
				t.Cleanup(func() { _ = objects.Close() })
				b := objectBackend(t, objects, "system", "")
				t.Cleanup(func() { _ = b.Close() })
				st := openTestStore(t, b)
				t.Cleanup(func() { _ = st.Close() })
				return st
			})
		})
	}
}

type withoutResume struct{ objstore.Store }

func TestObjectStoreBackend(t *testing.T) {
	ctx := t.Context()
	objects := memory.NewWithOptions(memory.Options{WatchHistory: 1})
	defer objects.Close()
	b := objectBackend(t, objects, "system", "")
	defer b.Close()
	write := func(key string) {
		t.Helper()
		if err := b.CommitCAS(ctx, "p/", nil, map[string][]byte{key: []byte("value")}); err != nil {
			t.Fatal(err)
		}
	}
	write("p/a")
	a, err := b.Get(ctx, "p/a")
	if err != nil {
		t.Fatal(err)
	}
	write("p/other/a")
	if err := b.CommitCAS(ctx, "p/", map[string]int64{"p/a": a.Version, "p/b": 0}, map[string][]byte{"p/b": []byte("new")}); err != nil {
		t.Fatal(err)
	}
	if err := b.CommitCAS(ctx, "p/", map[string]int64{"p/b": 0}, map[string][]byte{"p/a": nil}); !errors.Is(err, domain.ErrConflict) {
		t.Fatal(err)
	}
	if got, err := b.Get(ctx, "p/a"); err != nil || got.Version != a.Version {
		t.Fatalf("partial change: %v %v", got, err)
	}
	if err := b.CommitCAS(ctx, "p/", nil, map[string][]byte{"outside": nil}); !errors.Is(err, domain.ErrInvalid) {
		t.Fatal(err)
	}
	closed := func(ch <-chan kv.WatchEvent, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		select {
		case _, ok := <-ch:
			if ok {
				t.Fatal("expected resync")
			}
		case <-time.After(time.Second):
			t.Fatal("watch still open")
		}
	}
	closed(b.Watch(ctx, "p/", 0))
	unsupported := objectBackend(t, withoutResume{objects}, "system", "")
	defer unsupported.Close()
	closed(unsupported.Watch(ctx, "p/", 0))
	st := openTestStore(t, b)
	defer st.Close()
	revs, err := st.WatchRevisions(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	rev, err := st.BumpPolicyVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-revs:
		if got != rev {
			t.Fatalf("got %v want %v", got, rev)
		}
	case <-time.After(time.Second):
		t.Fatal("missing bump")
	}
	other := objectBackend(t, objects, "other", "entries")
	defer other.Close()
	if _, err := other.Get(ctx, "p/a"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal(err)
	}
	ch, err := b.Watch(ctx, "p/", 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	closed(ch, nil)
	if _, err := objects.Get(ctx, objstore.Key{Scope: "system", Kind: kv.DefaultObjStoreKind, Name: "p/a"}); err != nil {
		t.Fatal(err)
	}
}

// recordingWatchStore exposes the upstream watch lifetime, allowing the test
// to keep its subscriber stalled until the adapter has detected overflow.
type recordingWatchStore struct {
	*memory.Store
	watchCtx context.Context
}

func (s *recordingWatchStore) WatchFrom(ctx context.Context, after int64, ranges ...objstore.Range) (<-chan objstore.RevisionBatch, error) {
	s.watchCtx = ctx
	return s.Store.WatchFrom(ctx, after, ranges...)
}

func TestObjectStoreSlowSubscriberResnapshots(t *testing.T) {
	ctx := t.Context()
	objects := &recordingWatchStore{Store: memory.New()}
	defer objects.Close()
	b := objectBackend(t, objects, "system", "")
	defer b.Close()
	ch, err := b.Watch(ctx, "p/", 0)
	if err != nil {
		t.Fatal(err)
	}
	batch := make(map[string][]byte)
	for i := 0; i < 2*cap(ch)+1; i++ {
		batch[fmt.Sprintf("p/%d", i)] = []byte("live")
	}
	if err := b.CommitCAS(ctx, "p/", nil, batch); err != nil {
		t.Fatal(err)
	}
	select {
	case <-objects.watchCtx.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("stalled subscriber was not disconnected")
	}
	var n int
	for range ch {
		n++
	}
	if n >= len(batch) || n > cap(ch) {
		t.Fatalf("stalled subscriber retained %d of %d events; capacity %d", n, len(batch), cap(ch))
	}
	// Never treat the last partial notification as an authoritative snapshot.
	snapshot, err := b.List(ctx, "p/")
	if err != nil || len(snapshot) != len(batch) {
		t.Fatalf("resnapshot: %d records, error %v", len(snapshot), err)
	}
	revision := snapshot[0].Version // all records in this fixture share one commit
	ch, err = b.Watch(ctx, "p/", revision)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.CommitCAS(ctx, "p/", nil, map[string][]byte{"p/next": []byte("ok")}); err != nil {
		t.Fatal(err)
	}
	select {
	case event, ok := <-ch:
		if !ok || event.Entry.Key != "p/next" || event.Entry.Version <= revision {
			t.Fatalf("resubscribe did not observe fresh commit: %+v (open=%v)", event, ok)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("resubscribe missed fresh commit")
	}
}

func TestObjectStoreExplicitNamespace(t *testing.T) {
	objects := memory.New()
	defer objects.Close()
	for _, cfg := range []kv.ObjectStoreConfig{{}, {Scope: " system "}, {Scope: "system", Kind: " "}, {Scope: "sy\x00stem"}} {
		if b, e := kv.NewObjectStoreBackend(objects, cfg); b != nil || !errors.Is(e, domain.ErrInvalid) {
			t.Fatalf("accepted invalid namespace: %#v, %v", cfg, e)
		}
	}
	if b, e := kv.NewObjectStoreBackend(nil, kv.ObjectStoreConfig{Scope: "system"}); b != nil || !errors.Is(e, domain.ErrInvalid) {
		t.Fatalf("nil store: %v %v", b, e)
	}
}

type oneChangeStore struct{ objstore.Store }

func (oneChangeStore) MaxTransactionChanges() int { return 1 }

func TestObjectStoreTransactionLimitCountsChecks(t *testing.T) {
	ctx := t.Context()
	objects := memory.New()
	defer objects.Close()
	b := objectBackend(t, oneChangeStore{objects}, "system", "")
	defer b.Close()
	// The unchanged assertion uses a slot too. A split or truncated commit
	// could expose the changed row without verifying its precondition.
	if err := b.CommitCAS(ctx, "iam/", map[string]int64{"iam/guard": 0}, map[string][]byte{"iam/new": []byte("v")}); !errors.Is(err, objstore.ErrTransactionTooLarge) {
		t.Fatalf("limit: %v", err)
	}
	if _, err := b.Get(ctx, "iam/new"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("partially committed: %v", err)
	}
}

func TestObjectStoreFileHandoff(t *testing.T) {
	ctx := t.Context()
	dir := filepath.Join(t.TempDir(), "authority")
	openObjects := func() *file.Store {
		o, err := file.Open(dir, file.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	objects := openObjects()
	first := objectBackend(t, objects, "system", "")
	writer := openTestStore(t, first)
	realm := id.Realm{ID: "site", Name: "Site", Enabled: true, RootScopeID: "root"}
	acct := id.Account{ID: "a", RealmID: "site", Kind: id.AccountKindHuman, Email: "fixture@example.test"}
	sess := id.Session{ID: "s", RealmID: "site", AccountID: "a", TokenHash: "fixture", ExpiresAt: time.Now().Add(time.Hour)}
	revision, err := writer.WithPolicyTx(ctx, func(tx store.Store) error {
		if err := tx.CreateRealm(ctx, realm); err != nil {
			return err
		}
		if err := tx.CreateAccount(ctx, acct); err != nil {
			return err
		}
		if err := tx.CreateSession(ctx, sess); err != nil {
			return err
		}
		return tx.RevokeSession(ctx, realm.ID, sess.ID)
	})
	if err != nil {
		t.Fatal(err)
	}
	// This is the original host bridge layout: scope=system, kind=iam.KVEntry,
	// name=iam/... . A different tuple must never silently accept this dataset.
	if _, err := objects.Get(ctx, objstore.Key{Scope: "system", Kind: "iam.KVEntry", Name: "iam/meta/policy_version"}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if err := objects.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openObjects()
	defer reopened.Close()
	next := objectBackend(t, reopened, "system", "")
	defer next.Close()
	reader := openTestStore(t, next)
	defer reader.Close()
	err = reader.WithSnapshot(ctx, func(tx store.Store) error {
		if account, e := tx.GetAccount(ctx, realm.ID, acct.ID); e != nil || account.Email != acct.Email {
			t.Fatalf("account: %v, %v", account.ID, e)
		}
		if session, e := tx.GetSession(ctx, realm.ID, sess.ID); e != nil || session.RevokedAt == nil {
			t.Fatalf("revocation lost: %v", e)
		}
		if v, e := tx.PolicyVersion(ctx); e != nil || v != revision {
			t.Fatalf("revision got %d want %d: %v", v, revision, e)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	wrong := objectBackend(t, reopened, "_system", "")
	defer wrong.Close()
	if _, err := wrong.Get(ctx, "iam/meta/policy_version"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := next.Get(ctx, "iam/bad\x00key"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("control-char key want ErrNotFound, got %v", err)
	}
}
