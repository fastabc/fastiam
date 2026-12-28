package objstorecoord_test

import (
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastiam"
	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/coord"
	"github.com/fastabc/fastiam/coord/coordtest"
	"github.com/fastabc/fastiam/coord/objstorecoord"
	"github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store/kv"
	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/file"
	"github.com/fastabc/fastkit/objstore/memory"
)

func TestConformanceMemory(t *testing.T) {
	coordtest.Run(t, func(t *testing.T) coord.Coordinator {
		st := memory.New()
		t.Cleanup(func() { _ = st.Close() })
		c, err := objstorecoord.New(st, objstorecoord.Config{Scope: "_iam_coord"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	})
}

func TestConformanceFile(t *testing.T) {
	coordtest.Run(t, func(t *testing.T) coord.Coordinator {
		st, err := file.Open(filepath.Join(t.TempDir(), "state"), file.Options{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		c, err := objstorecoord.New(st, objstorecoord.Config{Scope: "_iam_coord"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	})
}

func TestHighContentionSingleUseAndPrune(t *testing.T) {
	ctx := t.Context()
	st := memory.New()
	defer st.Close()

	now := time.Date(2026, 12, 27, 11, 0, 0, 0, time.UTC)
	c, err := objstorecoord.New(st, objstorecoord.Config{
		Scope: "_iam_coord",
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	if err := c.Ephemeral().Set(ctx, "stepup", "tok-1", []byte("proof"), time.Minute); err != nil {
		t.Fatal(err)
	}
	var consumed atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			v, ok, err := c.Ephemeral().GetAndDelete(ctx, "stepup", "tok-1")
			if err != nil {
				t.Errorf("GetAndDelete: %v", err)
				return
			}
			if ok && string(v) == "proof" {
				consumed.Add(1)
			}
		})
	}
	wg.Wait()
	if consumed.Load() != 1 {
		t.Fatalf("consumed = %d, want 1", consumed.Load())
	}

	// PruneExpired cleans expired ephemeral and limiter records without removing live ones.
	if err := c.Ephemeral().Set(ctx, "stepup", "expiring", []byte("old"), 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := c.Ephemeral().Set(ctx, "stepup", "live", []byte("new"), 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := c.Limiter().Take(ctx, "login:u1", 5, 10*time.Second); err != nil || !ok {
		t.Fatalf("Take: ok=%v err=%v", ok, err)
	}
	now = now.Add(30 * time.Second)
	pruned, err := c.PruneExpired(ctx, 100)
	if err != nil || pruned != 2 {
		t.Fatalf("PruneExpired = (%d, %v), want (2, nil)", pruned, err)
	}
	got, ok, err := c.Ephemeral().GetAndDelete(ctx, "stepup", "live")
	if err != nil || !ok || string(got) != "new" {
		t.Fatalf("live record lost after PruneExpired: (%q, %v, %v)", got, ok, err)
	}

	// Close must not close the borrowed objstore.Store.
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Create(ctx, objstore.Object{
		Key:  objstore.Key{Scope: "host", Kind: "probe", Name: "alive"},
		Data: []byte("ok"),
	}); err != nil {
		t.Fatalf("borrowed store closed by Coordinator.Close: %v", err)
	}
}

func TestCrossReplicaStepUpSingleUse(t *testing.T) {
	ctx := t.Context()
	shared, err := file.Open(filepath.Join(t.TempDir(), "shared"), file.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer shared.Close()

	signingSecret := []byte("0123456789abcdef0123456789abcdef")
	box, err := cryptox.NewSecretBox("k1", map[string][]byte{"k1": signingSecret})
	if err != nil {
		t.Fatal(err)
	}
	hasher := password.PBKDF2Hasher{Iterations: 1000}

	openReplica := func() (*fastiam.Runtime, func()) {
		backend, err := kv.NewObjectStoreBackend(shared, kv.ObjectStoreConfig{Scope: "system"})
		if err != nil {
			t.Fatal(err)
		}
		kvStore, err := kv.Open(backend)
		if err != nil {
			t.Fatal(err)
		}
		crd, err := objstorecoord.New(shared, objstorecoord.Config{Scope: "_iam_coord"})
		if err != nil {
			t.Fatal(err)
		}
		rt, err := fastiam.NewSingleRealm(kvStore, fastiam.SingleRealmConfig{
			RealmID:             identity.SystemRealmID,
			SigningSecret:       signingSecret,
			SecretBox:           box,
			Hasher:              hasher,
			Ephemeral:           crd.Ephemeral(),
			Limiter:             crd.Limiter(),
			RevisionBroadcaster: crd.Revisions(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return rt, func() {
			_ = rt.Close()
			_ = crd.Close()
			_ = kvStore.Close()
			_ = backend.Close()
		}
	}

	rtA, closeA := openReplica()
	defer closeA()
	rtB, closeB := openReplica()
	defer closeB()

	acc, _, err := rtA.Identity.BootstrapSystemOwnerWithOptions(ctx, "ops@example.test", "StrongPass!2026", "ops", iam.BootstrapOptions{})
	if err != nil {
		t.Fatal(err)
	}
	loginRes, err := rtA.Identity.Login(ctx, identity.LoginInput{
		RealmID:    identity.SystemRealmID,
		Identifier: "ops@example.test",
		Password:   "StrongPass!2026",
	})
	if err != nil {
		t.Fatal(err)
	}
	stepUp, err := rtA.Identity.IssueStepUpToken(ctx, iam.StepUpInput{
		Principal: identity.Principal{
			RealmID:        identity.SystemRealmID,
			AccountID:      acc.ID,
			Kind:           identity.AccountKindHuman,
			CredentialKind: identity.AuthenticatedSession,
			CredentialID:   loginRes.Session.ID,
			SessionID:      loginRes.Session.ID,
		},
		Method:   iam.StepUpMethodPassword,
		Action:   "cert.export",
		TargetID: "cert-1",
		Password: "StrongPass!2026",
	})
	if err != nil {
		t.Fatalf("IssueStepUpToken on replica A: %v", err)
	}

	// Consume the one-time proof on replica B (different process/instance sharing objstore).
	if err := rtB.Identity.ConsumeStepUpToken(ctx, loginRes.Session.ID, identity.SystemRealmID, acc.ID, "cert.export", "cert-1", stepUp.Proof); err != nil {
		t.Fatalf("ConsumeStepUpToken on replica B: %v", err)
	}
	// Replay on replica A must fail.
	if err := rtA.Identity.ConsumeStepUpToken(ctx, loginRes.Session.ID, identity.SystemRealmID, acc.ID, "cert.export", "cert-1", stepUp.Proof); !errors.Is(err, iam.ErrStepUpInvalid) && !errors.Is(err, iam.ErrStepUpRequired) {
		t.Fatalf("replay on replica A = %v, want step-up error", err)
	}
}
