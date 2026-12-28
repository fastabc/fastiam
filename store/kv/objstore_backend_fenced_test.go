package kv_test

import (
	"context"
	"errors"
	"testing"

	"github.com/fastabc/fastiam/domain"
	"github.com/fastabc/fastiam/store/kv"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/memory"
)

func TestObjectStoreBackendPreservesNotFencedError(t *testing.T) {
	ctx := t.Context()
	base := memory.New()
	defer base.Close()

	lease, ok, err := base.AcquireLease(ctx, objstore.LeaseRequest{
		Name:     "leader",
		Holder:   "replica-2",
		Metadata: "https://replica-2.internal",
		TTL:      60_000_000_000,
	})
	if err != nil || !ok {
		t.Fatalf("AcquireLease: ok=%v err=%v", ok, err)
	}

	// Stale leader uses wrong holder against active lease -> objstore.FenceError.
	stale := base.Fenced(objstore.StaticFence("leader", "replica-1", lease.Token))
	backend, err := kv.NewObjectStoreBackend(stale, kv.ObjectStoreConfig{
		Scope: "system",
		Kind:  kv.DefaultObjStoreKind,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()

	err = backend.CommitCAS(ctx, "iam/", nil, map[string][]byte{"iam/accounts/a1": []byte(`{"id":"a1"}`)})
	if !objstore.IsFenceRejected(err) {
		t.Fatalf("CommitCAS under lost fence = %v, want objstore.ErrFenceRejected", err)
	}
	if errors.Is(err, domain.ErrConflict) {
		t.Fatalf("lost fence must not be downgraded to domain.ErrConflict: %v", err)
	}
	if meta, ok := objstore.FenceMetadata(err); !ok || meta != "https://replica-2.internal" {
		t.Fatalf("FenceMetadata = (%q, %v), want replica-2 leader hint", meta, ok)
	}

	// Verify canceled context is returned cleanly without masking.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := backend.CommitCAS(cctx, "iam/", nil, map[string][]byte{"iam/accounts/a1": []byte("x")}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled CommitCAS = %v, want context.Canceled", err)
	}
}
