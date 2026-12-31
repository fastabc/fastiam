package fastiam_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/fastabc/fastiam"
	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/memory"
)

type testConstraint struct{}
type testRule struct{ ns string }

func (testRule) ResourceType() string       { return "cfg" }
func (r testRule) Covers(target any) bool   { s, ok := target.(string); return ok && s == r.ns }
func (testConstraint) ResourceType() string { return "cfg" }
func (testConstraint) ParseGrant(raw json.RawMessage, _ []string) (fastiam.ResourceGrantRule, error) {
	var v struct {
		NS string `json:"ns"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || v.NS == "" {
		return nil, errors.New("bad")
	}
	return testRule{ns: v.NS}, nil
}
func (testConstraint) Discoverable(string) bool { return true }

func TestSingleRealmAndMultiRealmFacades(t *testing.T) {
	ctx := context.Background()
	secret := []byte("0123456789abcdef0123456789abcdef")

	// Single-realm mode with flat ScopeKinds + ResourceConstraint.
	single, err := fastiam.NewSingleRealm(memory.New(), fastiam.SingleRealmConfig{
		SigningSecret:     secret,
		SessionCookieName: "app_session",
		ScopeKinds:        []string{"tenant"},
		Hasher:            password.PBKDF2Hasher{Iterations: 1000},
		Constraints:       []fastiam.ResourceConstraint{testConstraint{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer single.Close()

	tenantNode, err := single.Scopes.CreateNode(ctx, authz.ScopeNode{
		ID: "t_alpha", ParentID: authz.RootScopeID, Kind: "tenant", Slug: "alpha", Name: "Alpha",
	})
	if err != nil {
		t.Fatalf("create tenant scope: %v", err)
	}
	if _, err := single.Scopes.CreateNode(ctx, authz.ScopeNode{
		ID: "nested", ParentID: tenantNode.ID, Kind: "tenant", Slug: "nested", Name: "Nested",
	}); err == nil {
		t.Fatal("single-realm MaxDepth=1 must reject nested scope")
	}
	owner, _, err := single.Identity.BootstrapSystemOwner(ctx, "root@example.test", "StrongPass-2026!", "Root")
	if err != nil {
		t.Fatal(err)
	}
	dec, err := single.Check(ctx, domainid.Principal{AccountID: owner.ID}, "app:doc.read", tenantNode.ID)
	if err != nil || !dec.Allowed {
		t.Fatalf("single-realm owner check: %+v err=%v", dec, err)
	}
	if err := single.RecordAudit(ctx, "doc.read", "d1", domainid.Principal{RealmID: domainid.SystemRealmID, AccountID: owner.ID}); err != nil {
		t.Fatal(err)
	}

	// Multi-realm mode with EnterpriseScopeSchema.
	multi, err := fastiam.NewMultiRealm(memory.New(), fastiam.MultiRealmConfig{
		SigningSecret: secret,
		Hasher:        password.PBKDF2Hasher{Iterations: 1000},
		ScopeSchema:   authz.EnterpriseScopeSchema(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer multi.Close()
	if _, err := multi.Scopes.CreateNode(ctx, authz.ScopeNode{
		ID: "org_1", ParentID: authz.RootScopeID, Kind: "org", Slug: "org1", Name: "Org 1",
	}); err != nil {
		t.Fatalf("multi-realm create org: %v", err)
	}
}

type closeCountingStore struct {
	store.Store
	calls  atomic.Int32
	result error
}

func (s *closeCountingStore) Close() error { s.calls.Add(1); return s.result }

func TestRuntimeCloseSharesStoreResult(t *testing.T) {
	want := errors.New("store close result")
	st := &closeCountingStore{Store: memory.New(), result: want}
	rt, err := fastiam.NewMultiRealm(st, fastiam.MultiRealmConfig{
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		Hasher:        password.PBKDF2Hasher{Iterations: password.MinPBKDF2Iterations},
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := rt.Close(); !errors.Is(err, want) {
				t.Errorf("Close: got %v, want %v", err, want)
			}
		})
	}
	wg.Wait()
	if got := st.calls.Load(); got != 1 {
		t.Fatalf("underlying close calls = %d, want 1", got)
	}
}

func TestRuntimeInvalidAuthConfigDoesNotSeedStore(t *testing.T) {
	st := memory.New()
	t.Cleanup(func() { _ = st.Close() })
	before, err := st.PolicyVersion(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	rt, err := fastiam.NewMultiRealm(st, fastiam.MultiRealmConfig{
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		Hasher:        password.PBKDF2Hasher{Iterations: 1},
	})
	if rt != nil || !errors.Is(err, password.ErrInvalidIterations) {
		t.Fatalf("runtime=%v, err=%v", rt, err)
	}
	if _, err := st.GetRealm(t.Context(), domainid.SystemRealmID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("invalid config seeded realm: %v", err)
	}
	if rev, err := st.PolicyVersion(t.Context()); err != nil || rev != before {
		t.Fatalf("unexpected policy revision %d -> %d, err=%v", before, rev, err)
	}
}

func TestRuntimeRealmSeedAndDepthConfiguration(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	hasher := password.PBKDF2Hasher{Iterations: password.MinPBKDF2Iterations}
	t.Run("single realm uses canonical ID and rejects retired default", func(t *testing.T) {
		st := memory.New()
		cfg := fastiam.SingleRealmConfig{SigningSecret: secret, Hasher: hasher, RealmID: "  Sales  ", Boundary: []string{"orders:items.read"}}
		rt, err := fastiam.NewSingleRealm(st, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rt.Close() })
		if err := rt.RecordAudit(t.Context(), "report.read", "report", domainid.Principal{}); err != nil {
			t.Fatal(err)
		}
		page, err := st.PageAudits(t.Context(), store.AuditEventFilter{RealmID: "sales", Action: "report.read"})
		if err != nil || page.Total != 1 {
			t.Fatalf("audit using canonical bound realm: total=%d err=%v", page.Total, err)
		}
		if err := rt.Realms.DeleteRealm(t.Context(), "sales"); err != nil {
			t.Fatal(err)
		}
		reopened, err := fastiam.NewSingleRealm(st, cfg)
		if reopened != nil || !errors.Is(err, store.ErrRealmRetired) {
			t.Fatalf("startup with retired configured realm: runtime=%v err=%v", reopened != nil, err)
		}
	})
	t.Run("multi realm preserves enterprise defaults and configured depth limit", func(t *testing.T) {
		rt, err := fastiam.NewMultiRealm(memory.New(), fastiam.MultiRealmConfig{
			SigningSecret: secret, Hasher: hasher, ScopeSchema: authz.ScopeSchema{MaxDepth: 1},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rt.Close() })
		newNode := func(id, parent, kind string) error {
			_, err := rt.Scopes.CreateNode(t.Context(), authz.ScopeNode{ID: id, ParentID: parent, Kind: authz.ScopeKind(kind), Slug: id, Name: id})
			return err
		}
		if err := newNode("project", authz.RootScopeID, "project"); !errors.Is(err, authz.ErrInvalidScopeKind) {
			t.Fatalf("unexpected default kind policy: %v", err)
		}
		if err := newNode("org", authz.RootScopeID, "org"); err != nil {
			t.Fatal(err)
		}
		if err := newNode("folder", "org", "folder"); !errors.Is(err, authz.ErrMaxDepthExceeded) {
			t.Fatalf("configured depth not enforced: %v", err)
		}
	})
}
