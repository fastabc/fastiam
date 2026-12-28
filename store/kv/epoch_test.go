package kv_test

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/kv"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/file"
	"github.com/fastabc/fastkit/objstore/memory"
)

const epochFixtureKey = "iam/meta/transaction_epoch"

func epochValue(t *testing.T, b kv.Backend, key string) int64 {
	t.Helper()
	e, err := b.Get(t.Context(), key)
	if err != nil || len(e.Value) != 8 {
		t.Fatalf("epoch missing or malformed: %v", err)
	}
	return int64(binary.BigEndian.Uint64(e.Value))
}

func epochStore(t *testing.T, b kv.Backend, opts ...kv.Option) *kv.Store {
	t.Helper()
	st := openTestStore(t, b, opts...)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func eachEpochBackend(t *testing.T, test func(*testing.T, kv.Backend)) {
	t.Helper()
	t.Run("memory", func(t *testing.T) {
		b := kv.NewMemoryBackend()
		t.Cleanup(func() { _ = b.Close() })
		test(t, b)
	})
	t.Run("objectstore", func(t *testing.T) {
		objects := memory.New()
		t.Cleanup(func() { _ = objects.Close() })
		b := objectBackend(t, objects, "isolated", "")
		t.Cleanup(func() { _ = b.Close() })
		test(t, b)
	})
}

// Two callbacks operate on the same snapshot but distinct benign audit
// records. Exactly one stale-view CAS must win; the callbacks run only once.
func TestEpochSerializesIndependentStores(t *testing.T) {
	eachEpochBackend(t, func(t *testing.T, b kv.Backend) {
		for _, mode := range []string{"ordinary", "fence", "policy"} {
			t.Run(mode, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				prefix := mode + "/"
				a := epochStore(t, b, kv.WithPrefix(prefix))
				z := epochStore(t, b, kv.WithPrefix(prefix))
				if err := a.AppendAudit(ctx, domainaudit.Event{ID: "seed"}); err != nil {
					t.Fatal(err)
				}
				key := prefix + "meta/transaction_epoch"
				before := epochValue(t, b, key)
				previousPolicy, err := a.PolicyVersion(ctx)
				if err != nil {
					t.Fatal(err)
				}
				entered := make(chan struct{}, 2)
				release := make(chan struct{})
				results := make(chan error, 2)
				for i, st := range []*kv.Store{a, z} {
					go func() {
						body := func(tx store.Store) error {
							err := tx.AppendAudit(ctx, domainaudit.Event{ID: fmt.Sprintf("record-%d", i)})
							entered <- struct{}{}
							if err != nil {
								return err
							}
							select {
							case <-release:
								return nil
							case <-ctx.Done():
								return ctx.Err()
							}
						}
						var err error
						switch mode {
						case "ordinary":
							err = st.WithTx(ctx, body)
						case "fence":
							_, err = st.WithPolicyFence(ctx, body)
						case "policy":
							_, err = st.WithPolicyTx(ctx, body)
						}
						results <- err
					}()
				}
				for range 2 {
					select {
					case <-entered:
					case <-ctx.Done():
						t.Fatal("callbacks did not acquire a view")
					}
				}
				close(release)
				ok, conflict := 0, 0
				for range 2 {
					select {
					case err := <-results:
						switch {
						case err == nil:
							ok++
						case errors.Is(err, domain.ErrConflict):
							conflict++
						default:
							t.Fatal(err)
						}
					case <-ctx.Done():
						t.Fatal("transaction did not complete")
					}
				}
				if ok != 1 || conflict != 1 {
					t.Fatalf("commits=%d conflicts=%d", ok, conflict)
				}
				if len(entered) != 0 {
					t.Fatal("a callback was retried")
				}
				page, err := a.PageAudits(ctx, store.AuditEventFilter{})
				if err != nil || page.Total != 2 {
					t.Fatalf("unexpected committed audit count=%d: %v", page.Total, err)
				}
				if got := epochValue(t, b, key); got != before+1 {
					t.Fatalf("epoch=%d want %d", got, before+1)
				}
				wantPolicy := previousPolicy
				if mode == "policy" {
					wantPolicy++
				}
				if got, err := a.PolicyVersion(ctx); err != nil || got != wantPolicy {
					t.Fatalf("policy version changed incorrectly: %d %v", got, err)
				}
			})
		}
	})
}

func TestEpochInitializationAndReadOnlyTransactions(t *testing.T) {
	eachEpochBackend(t, func(t *testing.T, b kv.Backend) {
		ctx := t.Context()
		st := epochStore(t, b)
		noop := func(store.Store) error { return nil }
		if err := st.WithSnapshot(ctx, noop); err != nil {
			t.Fatal(err)
		}
		if err := st.WithTx(ctx, noop); err != nil {
			t.Fatal(err)
		}
		if rev, err := st.WithPolicyFence(ctx, noop); err != nil || rev != 0 {
			t.Fatalf("no-op fence: %d %v", rev, err)
		}
		if _, err := b.Get(ctx, epochFixtureKey); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("no-op initialized epoch: %v", err)
		}
		if err := st.AppendAudit(ctx, domainaudit.Event{ID: "first"}); err != nil {
			t.Fatal(err)
		}
		if got := epochValue(t, b, epochFixtureKey); got != 1 {
			t.Fatalf("initial epoch=%d", got)
		}
		if _, err := b.Get(ctx, "iam/scopes/"+authz.RootScopeID); err != nil {
			t.Fatal("root not persisted", err)
		}
		if err := st.AppendAudit(ctx, domainaudit.Event{ID: "first"}); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("duplicate event: %v", err)
		}
		abort := errors.New("fixture callback abort")
		if err := st.WithTx(ctx, func(tx store.Store) error {
			if err := tx.AppendAudit(ctx, domainaudit.Event{ID: "aborted"}); err != nil {
				return err
			}
			return abort
		}); !errors.Is(err, abort) {
			t.Fatal(err)
		}
		if got := epochValue(t, b, epochFixtureKey); got != 1 {
			t.Fatalf("aborted or duplicate write advanced epoch %d", got)
		}
		other := epochStore(t, b, kv.WithPrefix("iam/nested"))
		if err := other.AppendLoginEvent(ctx, domainaudit.LoginEvent{ID: "other"}); err != nil {
			t.Fatal(err)
		}
		if epochValue(t, b, epochFixtureKey) != 1 || epochValue(t, b, "iam/nested/meta/transaction_epoch") != 1 {
			t.Fatal("nested namespace did not isolate epochs")
		}
		if rev, err := st.BumpPolicyVersion(ctx); err != nil || rev != 2 {
			t.Fatalf("policy bump: %d %v", rev, err)
		}
		if got := epochValue(t, b, epochFixtureKey); got != 2 {
			t.Fatalf("policy transaction epoch=%d", got)
		}
		reopened := epochStore(t, b)
		if err := reopened.AppendLoginEvent(ctx, domainaudit.LoginEvent{ID: "reopened"}); err != nil {
			t.Fatal(err)
		}
		if got := epochValue(t, b, epochFixtureKey); got != 3 {
			t.Fatalf("reopen lost epoch: %d", got)
		}
		if rev, err := reopened.PolicyVersion(ctx); err != nil || rev != 2 {
			t.Fatalf("non-policy write changed policy: %d %v", rev, err)
		}
	})
}

func TestEpochOptimizedWritesInvalidatePendingSnapshot(t *testing.T) {
	eachEpochBackend(t, func(t *testing.T, b kv.Backend) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		st := epochStore(t, b)
		other := epochStore(t, b)
		now := time.Now().UTC()
		if err := st.CreateSession(ctx, domainid.Session{ID: "session", RealmID: "fixture", TokenHash: "fixture", ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name  string
			write func() error
		}{
			{"audit", func() error { return other.AppendAudit(ctx, domainaudit.Event{ID: "live-audit"}) }},
			{"login", func() error { return other.AppendLoginEvent(ctx, domainaudit.LoginEvent{ID: "live-login"}) }},
			{"session", func() error { return other.TouchSession(ctx, "session", now, now) }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				before := epochValue(t, b, epochFixtureKey)
				err := st.WithTx(ctx, func(tx store.Store) error {
					if err := tx.AppendAudit(ctx, domainaudit.Event{ID: "stale-" + tc.name}); err != nil {
						return err
					}
					return tc.write()
				})
				if !errors.Is(err, domain.ErrConflict) {
					t.Fatalf("stale transaction committed: %v", err)
				}
				if got := epochValue(t, b, epochFixtureKey); got != before+1 {
					t.Fatalf("direct write did not guard epoch: %d want %d", got, before+1)
				}
				if _, err := b.Get(ctx, "iam/audits/stale-"+tc.name); !errors.Is(err, domain.ErrNotFound) {
					t.Fatalf("partial stale write: %v", err)
				}
			})
		}
		before := epochValue(t, b, epochFixtureKey)
		if err := other.TouchSession(ctx, "session", now, now); err != nil {
			t.Fatal(err)
		}
		if epochValue(t, b, epochFixtureKey) != before {
			t.Fatal("no-op activity touch advanced epoch")
		}
	})
}

func TestEpochMalformedOverflowAndCapacity(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value []byte
	}{
		{"malformed", []byte{1}},
		{"zero", binary.BigEndian.AppendUint64(nil, 0)},
		{"overflow", binary.BigEndian.AppendUint64(nil, math.MaxInt64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			b := kv.NewMemoryBackend()
			t.Cleanup(func() { _ = b.Close() })
			if err := b.CommitCAS(ctx, "iam/", nil, map[string][]byte{epochFixtureKey: tc.value}); err != nil {
				t.Fatal(err)
			}
			st := epochStore(t, b)
			if err := st.AppendAudit(ctx, domainaudit.Event{ID: "direct"}); err == nil {
				t.Fatal("invalid epoch permitted direct write")
			}
			if err := st.WithTx(ctx, func(tx store.Store) error { return tx.AppendAudit(ctx, domainaudit.Event{ID: "tx"}) }); err == nil {
				t.Fatal("invalid epoch permitted transaction write")
			}
			for _, id := range []string{"direct", "tx"} {
				if _, err := b.Get(ctx, "iam/audits/"+id); !errors.Is(err, domain.ErrNotFound) {
					t.Fatal("partial write", err)
				}
			}
			err := st.WithSnapshot(ctx, func(store.Store) error { return nil })
			if (tc.name == "overflow") != (err == nil) {
				t.Fatalf("snapshot validation: %v", err)
			}
		})
	}
	t.Run("capacity", func(t *testing.T) {
		ctx := t.Context()
		objects := memory.New()
		t.Cleanup(func() { _ = objects.Close() })
		b := objectBackend(t, objects, "isolated", "")
		t.Cleanup(func() { _ = b.Close() })
		st := epochStore(t, b)
		if err := st.AppendAudit(ctx, domainaudit.Event{ID: "before"}); err != nil {
			t.Fatal(err)
		}
		limited := objectBackend(t, oneChangeStore{objects}, "isolated", "")
		t.Cleanup(func() { _ = limited.Close() })
		ls := epochStore(t, limited)
		if err := ls.AppendAudit(ctx, domainaudit.Event{ID: "reject"}); !errors.Is(err, objstore.ErrTransactionTooLarge) {
			t.Fatalf("epoch slot not counted: %v", err)
		}
		if epochValue(t, b, epochFixtureKey) != 1 {
			t.Fatal("rejected batch advanced epoch")
		}
		if _, err := b.Get(ctx, "iam/audits/reject"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatal("partial write", err)
		}
	})
}

func TestEpochPersistsOnFileReopen(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "wal")
	for i := range 2 {
		func() {
			objects, err := file.Open(path, file.Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer objects.Close()
			b := objectBackend(t, objects, "isolated", "")
			defer b.Close()
			st := openTestStore(t, b)
			defer st.Close()
			if err := st.AppendAudit(ctx, domainaudit.Event{ID: fmt.Sprintf("event-%d", i)}); err != nil {
				t.Fatal(err)
			}
			if got := epochValue(t, b, epochFixtureKey); got != int64(i+1) {
				t.Fatalf("persistent epoch: %d after %d", got, i)
			}
			if page, err := st.PageAudits(ctx, store.AuditEventFilter{}); err != nil || page.Total != i+1 {
				t.Fatalf("persistent audit count: %d %v", page.Total, err)
			}
		}()
	}
}

// The fixture injects only definite precondition failures or an opaque
// backend error without mutating state.
type epochFaultBackend struct {
	kv.Backend
	failFor, calls int
	err            error
}

func (b *epochFaultBackend) CommitCAS(ctx context.Context, prefix string, expected map[string]int64, changes map[string][]byte) error {
	b.calls++
	if b.failFor > 0 {
		b.failFor--
		return b.err
	}
	return b.Backend.CommitCAS(ctx, prefix, expected, changes)
}

func TestEpochDirectAppendRetryBoundaries(t *testing.T) {
	ctx := t.Context()
	b := &epochFaultBackend{Backend: kv.NewMemoryBackend(), failFor: 1, err: domain.ErrConflict}
	t.Cleanup(func() { _ = b.Close() })
	st := epochStore(t, b)
	// Initialization may also contend. As an internal immutable append,
	// it can retry the definite failed CAS without rerunning a host callback.
	if err := st.AppendAudit(ctx, domainaudit.Event{ID: "init"}); err != nil || b.calls != 2 {
		t.Fatalf("initial append did not retry safely: calls %d %v", b.calls, err)
	}
	if epochValue(t, b, epochFixtureKey) != 1 {
		t.Fatal("retry duplicated initial commit")
	}
	b.failFor = 1
	before := b.calls
	if err := st.AppendLoginEvent(ctx, domainaudit.LoginEvent{ID: "live"}); err != nil || b.calls != before+2 {
		t.Fatalf("direct append did not retry safely: calls %d %v", b.calls-before, err)
	}
	before = b.calls
	if err := st.AppendLoginEvent(ctx, domainaudit.LoginEvent{ID: "live"}); !errors.Is(err, domain.ErrConflict) || b.calls != before+1 {
		t.Fatalf("duplicate event was retried: calls %d %v", b.calls-before, err)
	}
	for _, tc := range []struct {
		name               string
		err                error
		failFor, wantCalls int
	}{
		{"unknown", errors.New("fixture unknown commit outcome"), 1, 1},
		{"fence", objstore.ErrFenceRejected, 1, 1},
		{"contention", domain.ErrConflict, 100, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b.err, b.failFor = tc.err, tc.failFor
			before := b.calls
			if err := st.AppendAudit(ctx, domainaudit.Event{ID: tc.name}); !errors.Is(err, tc.err) || b.calls != before+tc.wantCalls {
				t.Fatalf("unexpected retries: calls=%d %v", b.calls-before, err)
			}
			if _, err := b.Get(ctx, "iam/audits/"+tc.name); !errors.Is(err, domain.ErrNotFound) {
				t.Fatal("failed append mutated records", err)
			}
		})
	}
	if epochValue(t, b, epochFixtureKey) != 2 {
		t.Fatal("failed append advanced epoch")
	}
}
