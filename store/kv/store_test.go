package kv_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastiam/domain"
	domainaudit "github.com/fastabc/fastiam/domain/audit"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/kv"
	"github.com/fastabc/fastiam/store/storetest"
)

// openTestStore checks constructor errors while leaving backend ownership with
// the calling test (some tests intentionally share a backend across stores).
func openTestStore(t *testing.T, backend kv.Backend, opts ...kv.Option) *kv.Store {
	t.Helper()
	st, err := kv.Open(backend, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestKVStoreConformance(t *testing.T) {
	storetest.Run(t, func(t *testing.T) store.Store {
		st := openTestStore(t, kv.NewMemoryBackend())
		t.Cleanup(func() { _ = st.Close() })
		return st
	})
}

func TestMemoryBackendCommitCASIsAtomicAndKeySetScoped(t *testing.T) {
	ctx := t.Context()
	b := kv.NewMemoryBackend()
	if err := b.CommitCAS(ctx, "p/", map[string]int64{"p/a": 0}, map[string][]byte{"p/a": []byte("a")}); err != nil {
		t.Fatal(err)
	}
	aEntry, err := b.Get(ctx, "p/a")
	if err != nil {
		t.Fatal(err)
	}
	// Concurrent write to an unrelated key must NOT conflict with key-set CAS on p/a and p/b.
	if err := b.CommitCAS(ctx, "p/", map[string]int64{"p/unrelated": 0}, map[string][]byte{"p/unrelated": []byte("u")}); err != nil {
		t.Fatal(err)
	}
	// Stale version on p/a MUST fail with ErrConflict without mutating p/b.
	if err := b.CommitCAS(ctx, "p/", map[string]int64{"p/a": aEntry.Version + 99, "p/b": 0}, map[string][]byte{"p/a": nil, "p/b": []byte("b")}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("stale version: got %v want ErrConflict", err)
	}
	if _, err := b.Get(ctx, "p/b"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("conflict partially applied p/b: %v", err)
	}

	expected := map[string]int64{"p/a": aEntry.Version, "p/b": 0}
	changes := map[string][]byte{"p/a": nil, "p/b": []byte("b")}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := b.CommitCAS(canceled, "p/", expected, changes); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled commit: %v", err)
	}
	if err := b.CommitCAS(ctx, "p/", expected, map[string][]byte{"outside": []byte("value")}); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("cross-prefix commit: %v", err)
	}
	if err := b.CommitCAS(ctx, "p/", expected, changes); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Get(ctx, "p/a"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("delete p/a: %v", err)
	}
	if got, err := b.Get(ctx, "p/b"); err != nil || string(got.Value) != "b" {
		t.Fatalf("insert p/b: %v", err)
	}
}

func TestKVRejectsInvalidRevision(t *testing.T) {
	ctx := t.Context()
	for _, raw := range [][]byte{{1}, make([]byte, 8), {0xff, 0, 0, 0, 0, 0, 0, 0}} {
		b := kv.NewMemoryBackend()
		if err := b.CommitCAS(ctx, "iam/", map[string]int64{"iam/meta/policy_version": 0}, map[string][]byte{"iam/meta/policy_version": raw}); err != nil {
			t.Fatal(err)
		}
		st := openTestStore(t, b)
		if _, err := st.PolicyVersion(ctx); err == nil {
			t.Error("malformed revision accepted")
		}
		if err := st.WithSnapshot(ctx, func(store.Store) error { return nil }); err == nil {
			t.Error("snapshot fell back to initial revision")
		}
		if _, err := st.BumpPolicyVersion(ctx); err == nil {
			t.Error("overwrote malformed revision")
		}
		_ = st.Close()
	}
}

func TestKVConcurrentPolicyChangeAbortsStaleWriter(t *testing.T) {
	ctx := t.Context()
	b := kv.NewMemoryBackend()
	first, second := openTestStore(t, b), openTestStore(t, b)
	defer first.Close()
	defer second.Close()
	rm := domainid.Realm{ID: "app", Name: "App", Enabled: true, RootScopeID: authz.RootScopeID}
	if err := first.CreateRealm(ctx, rm); err != nil {
		t.Fatal(err)
	}
	var committed int64
	_, err := first.WithPolicyTx(ctx, func(tx store.Store) error {
		observed, err := tx.GetRealm(ctx, rm.ID)
		if err != nil || !observed.Enabled {
			t.Fatalf("initial realm: %v", err)
		}
		rm.Enabled = false
		committed, err = second.WithPolicyTx(ctx, func(other store.Store) error { return other.UpdateRealm(ctx, rm) })
		if err != nil {
			return err
		}
		return tx.UpsertRole(ctx, authz.PolicyRole{ID: "stale", RealmID: rm.ID, ScopeID: authz.RootScopeID})
	})
	if !errors.Is(err, domain.ErrConflict) {
		t.Errorf("expected a revision conflict, got %v", err)
	}
	if _, err := second.GetRole(ctx, "stale"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("stale transaction published a role: %v", err)
	}
	if rev, err := first.PolicyVersion(ctx); err != nil || rev != committed {
		t.Errorf("revision=%d err=%v, want %d", rev, err, committed)
	}
}

func TestKVPreservesAndIsolatesNestedNamespacesConcurrently(t *testing.T) {
	ctx := t.Context()
	b := kv.NewMemoryBackend()
	outer, err := kv.Open(b, kv.WithPrefix("app"))
	if err != nil {
		t.Fatal(err)
	}
	defer outer.Close()
	inner, err := kv.Open(b, kv.WithPrefix("app/iam"))
	if err != nil {
		t.Fatal(err)
	}
	defer inner.Close()

	var wg sync.WaitGroup
	errCh := make(chan error, 64)
	for i := range 20 {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			_, err := outer.WithPolicyTx(ctx, func(tx store.Store) error {
				return tx.UpsertRole(ctx, authz.PolicyRole{ID: fmt.Sprintf("outer_%d", idx), ScopeID: authz.RootScopeID, Name: "O"})
			})
			if err != nil {
				errCh <- fmt.Errorf("outer %d: %w", idx, err)
			}
		}(i)
		go func(idx int) {
			defer wg.Done()
			_, err := inner.WithPolicyTx(ctx, func(tx store.Store) error {
				return tx.UpsertRole(ctx, authz.PolicyRole{ID: fmt.Sprintf("inner_%d", idx), ScopeID: authz.RootScopeID, Name: "I"})
			})
			if err != nil {
				errCh <- fmt.Errorf("inner %d: %w", idx, err)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if roles, err := outer.ListRoles(ctx, store.RoleFilter{}); err != nil || len(roles) != 20 {
		t.Fatalf("outer roles = %d err=%v, want 20", len(roles), err)
	}
	if roles, err := inner.ListRoles(ctx, store.RoleFilter{}); err != nil || len(roles) != 20 {
		t.Fatalf("inner roles = %d err=%v, want 20", len(roles), err)
	}
}

func TestKVPrefixValidationAndOpen(t *testing.T) {
	b := kv.NewMemoryBackend()
	if _, err := kv.Open(nil); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("nil backend = %v, want ErrInvalid", err)
	}
	for _, tc := range []struct {
		in, want string
	}{
		{"", "iam/"},
		{"app", "app/"},
		{"prod/app-a/iam", "prod/app-a/iam/"},
		{"prod/app_a/iam/", "prod/app_a/iam/"},
	} {
		got, err := kv.ValidatePrefix(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ValidatePrefix(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{
		"/leading",
		"a//b",
		"a/../b",
		"..",
		".",
		"has space",
		"has\tcontrol",
		" trailing ",
		strings.Repeat("a", 129),
	} {
		if _, err := kv.Open(b, kv.WithPrefix(bad)); !errors.Is(err, domain.ErrInvalid) {
			t.Errorf("Open(prefix=%q) = %v, want ErrInvalid", bad, err)
		}
	}
}

func TestKVOpenValidationErrors(t *testing.T) {
	ctx := t.Context()
	invalidPrefix := kv.WithPrefix("/bad")
	_, prefixErr := kv.ValidatePrefix("/bad")
	_, backendErr := kv.Open(nil)
	if prefixErr == nil || backendErr == nil || prefixErr.Error() == backendErr.Error() {
		t.Fatalf("expected distinct invalid-prefix and nil-backend errors: %v, %v", prefixErr, backendErr)
	}
	for _, tc := range []struct {
		name    string
		backend kv.Backend
		opts    []kv.Option
		want    error
	}{
		{"backend", nil, nil, backendErr},
		{"prefix", kv.NewMemoryBackend(), []kv.Option{invalidPrefix}, prefixErr},
		{"both", nil, []kv.Option{invalidPrefix}, backendErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := kv.Open(tc.backend, tc.opts...)
			if st != nil || !errors.Is(err, domain.ErrInvalid) || err.Error() != tc.want.Error() {
				t.Fatalf("Open: %v, %v; want %v", st, err, tc.want)
			}
		})
	}
	st, err := kv.Open(kv.NewMemoryBackend(), nil, kv.WithPrefix("custom"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if st.Prefix() != "custom/" {
		t.Fatalf("Open prefix = %q", st.Prefix())
	}
	if err := st.CreateRealm(ctx, domainid.Realm{ID: "custom"}); err != nil {
		t.Fatal(err)
	}
}

type countingBackend struct {
	kv.Backend
	lists atomic.Int64
	gets  atomic.Int64
}

func (c *countingBackend) List(ctx context.Context, prefix string) ([]kv.Entry, error) {
	c.lists.Add(1)
	return c.Backend.List(ctx, prefix)
}

func (c *countingBackend) Get(ctx context.Context, key string) (kv.Entry, error) {
	c.gets.Add(1)
	return c.Backend.Get(ctx, key)
}

func TestKVHotPathO1WithTenThousandAudits(t *testing.T) {
	ctx := t.Context()
	cb := &countingBackend{Backend: kv.NewMemoryBackend()}
	st, err := kv.Open(cb)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Now().UTC().Truncate(time.Millisecond)
	if err := st.CreateRealm(ctx, domainid.Realm{ID: "app", Name: "App", Enabled: true, RootScopeID: authz.RootScopeID}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAccount(ctx, domainid.Account{ID: "alice", RealmID: "app", Email: "alice@example.test", Kind: domainid.AccountKindHuman}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, domainid.Session{ID: "s1", RealmID: "app", AccountID: "alice", TokenHash: "tok_hash_hot", ExpiresAt: now.Add(time.Hour), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	// Populate 10,000 historical audit records directly via O(1) AppendAudit.
	cb.lists.Store(0)
	for i := range 10_000 {
		if err := st.AppendAudit(ctx, domainaudit.Event{
			ID: fmt.Sprintf("aud_%05d", i), OccurredAt: now.Add(-time.Duration(i) * time.Second),
			RealmID: "app", ActorID: "alice", ScopeID: authz.RootScopeID, Action: "iam.test", Result: domainaudit.OutcomeSuccess,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if lists := cb.lists.Load(); lists != 0 {
		t.Fatalf("10k AppendAudit triggered %d full List calls, want 0", lists)
	}

	cb.lists.Store(0)
	cb.gets.Store(0)
	sess, err := st.GetSessionByTokenHash(ctx, "tok_hash_hot")
	if err != nil || sess.ID != "s1" {
		t.Fatalf("GetSessionByTokenHash: %+v err=%v", sess, err)
	}
	if lists := cb.lists.Load(); lists != 0 {
		t.Fatalf("GetSessionByTokenHash triggered %d List calls, want 0", lists)
	}
	if gets := cb.gets.Load(); gets != 2 {
		t.Fatalf("GetSessionByTokenHash gets = %d, want 2 (idx + session)", gets)
	}

	cb.lists.Store(0)
	if err := st.TouchSession(ctx, "s1", now.Add(10*time.Minute), now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if lists := cb.lists.Load(); lists != 0 {
		t.Fatalf("TouchSession triggered %d List calls, want 0", lists)
	}
}

func TestKVReadOnlySnapshotRejectsWrites(t *testing.T) {
	ctx := t.Context()
	st := openTestStore(t, kv.NewMemoryBackend())
	defer st.Close()
	err := st.WithSnapshot(ctx, func(tx store.Store) error {
		if err := tx.CreateRealm(ctx, domainid.Realm{ID: "blocked"}); !errors.Is(err, store.ErrReadOnlySnapshot) {
			t.Fatalf("CreateRealm in snapshot = %v, want ErrReadOnlySnapshot", err)
		}
		if err := tx.WithTx(ctx, func(store.Store) error { return nil }); !errors.Is(err, store.ErrReadOnlySnapshot) {
			t.Fatalf("WithTx in snapshot = %v, want ErrReadOnlySnapshot", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestKVEventIDAndOwnedKeyAndInvalidKeyParity(t *testing.T) {
	ctx := t.Context()
	st := openTestStore(t, kv.NewMemoryBackend())
	defer st.Close()
	for _, bad := range []string{"", "a/b"} {
		if err := st.AppendAudit(ctx, domainaudit.Event{ID: bad, RealmID: "app"}); !errors.Is(err, domain.ErrInvalid) {
			t.Errorf("AppendAudit(%q) = %v, want ErrInvalid", bad, err)
		}
		if err := st.AppendLoginEvent(ctx, domainaudit.LoginEvent{ID: bad, RealmID: "app"}); !errors.Is(err, domain.ErrInvalid) {
			t.Errorf("AppendLoginEvent(%q) = %v, want ErrInvalid", bad, err)
		}
	}
}

func TestKVTouchCredentialUsageZeroLists(t *testing.T) {
	ctx := t.Context()
	cb := &countingBackend{Backend: kv.NewMemoryBackend()}
	st := openTestStore(t, cb)
	defer st.Close()
	now := time.Now().UTC().Truncate(time.Second)
	if err := st.CreateRealm(ctx, domainid.Realm{ID: "app", RootScopeID: authz.RootScopeID, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAccount(ctx, domainid.Account{ID: "a1", RealmID: "app", Email: "a1@example.test", AdminState: domainid.AccountAdminEnabled}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCredential(ctx, domainid.Credential{ID: "c1", RealmID: "app", AccountID: "a1", Type: domainid.CredentialTypePAT, SecretHash: "h_c1", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	cb.lists.Store(0)
	if err := st.TouchCredentialUsage(ctx, "c1", now.Add(time.Minute), now.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
	if lists := cb.lists.Load(); lists != 0 {
		t.Fatalf("TouchCredentialUsage triggered %d List calls, want 0", lists)
	}
	got, err := st.GetCredential(ctx, "app", "c1")
	if err != nil || got.SecretHash != "h_c1" || got.LastUsedAt == nil || !got.LastUsedAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("TouchCredentialUsage corrupted credential: %+v err=%v", got, err)
	}
}
