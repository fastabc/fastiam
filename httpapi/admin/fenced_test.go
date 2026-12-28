package admin_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/fastabc/fastiam"
	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/httpapi/admin"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store/kv"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/memory"
)

func TestAdminWriteUnderLostFenceReturns503(t *testing.T) {
	ctx := t.Context()
	base := memory.New()
	defer base.Close()

	lease1, ok, err := base.AcquireLease(ctx, objstore.LeaseRequest{
		Name: "leader", Holder: "replica-1", Metadata: "https://r1.internal", TTL: time.Minute,
	})
	if err != nil || !ok {
		t.Fatalf("AcquireLease r1: ok=%v err=%v", ok, err)
	}
	fenced := base.Fenced(objstore.StaticFence("leader", "replica-1", lease1.Token))
	backend, err := kv.NewObjectStoreBackend(fenced, kv.ObjectStoreConfig{Scope: "system"})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	kvStore, err := kv.Open(backend)
	if err != nil {
		t.Fatal(err)
	}
	defer kvStore.Close()

	rt, err := fastiam.NewSingleRealm(kvStore, fastiam.SingleRealmConfig{
		RealmID:       identity.SystemRealmID,
		SigningSecret: bytes.Repeat([]byte{0x42}, 48),
		Hasher:        password.PBKDF2Hasher{Iterations: 1000},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	_, _, err = rt.Identity.BootstrapSystemOwnerWithOptions(ctx, "admin@example.test", "StrongPass!2026", "admin", iam.BootstrapOptions{})
	if err != nil {
		t.Fatal(err)
	}
	login, err := rt.Identity.Login(ctx, identity.LoginInput{
		RealmID:    identity.SystemRealmID,
		Identifier: "admin@example.test",
		Password:   "StrongPass!2026",
		HTTPS:      true,
	})
	if err != nil {
		t.Fatal(err)
	}

	h, err := admin.NewHandler(admin.Config{
		Runtime: rt,
		Mode:    admin.ModeSingleRealm,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate lease loss: replica-2 takes leadership after replica-1 releases.
	if err := base.ReleaseLease(ctx, objstore.LeaseRequest{Name: "leader", Holder: "replica-1", Token: lease1.Token}); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := base.AcquireLease(ctx, objstore.LeaseRequest{
		Name: "leader", Holder: "replica-2", Metadata: "https://r2.internal", TTL: time.Minute,
	}); err != nil || !ok {
		t.Fatalf("AcquireLease r2: ok=%v err=%v", ok, err)
	}

	req := httptest.NewRequest(http.MethodPost, "https://console.test/accounts", bytes.NewReader([]byte(`{"email":"u2@example.test","username":"u2","display_name":"U2"}`)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+login.Token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("write under lost fence = %d (%s), want 503", rec.Code, rec.Body.String())
	}
}
