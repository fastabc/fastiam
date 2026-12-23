package memory_test

import (
	"testing"
	"time"

	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/memory"
	"github.com/fastabc/fastiam/store/storetest"
)

func TestMemoryStoreConformance(t *testing.T) {
	storetest.Run(t, func(*testing.T) store.Store {
		return memory.New()
	})
}

func TestConcurrentRevocationSurvivesTransactionCommit(t *testing.T) {
	ctx, st := t.Context(), memory.New()
	if err := st.CreateSession(ctx, domainid.Session{ID: "s", RealmID: "app", TokenHash: "hash", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var revokeErr error
	err := st.WithTx(ctx, func(tx store.Store) error {
		go func() {
			defer close(done)
			revokeErr = st.RevokeSession(ctx, "app", "s")
		}()
		// Give a writer that bypasses transaction serialization time to finish.
		select {
		case <-done:
		case <-time.After(50 * time.Millisecond):
		}
		return tx.CreateRealm(ctx, domainid.Realm{ID: "other"})
	})
	<-done
	if err != nil || revokeErr != nil {
		t.Fatalf("commit: %v, revoke: %v", err, revokeErr)
	}
	if sess, err := st.GetSession(ctx, "app", "s"); err != nil || sess.RevokedAt == nil {
		t.Fatalf("concurrent revocation lost: %v", err)
	}
}
