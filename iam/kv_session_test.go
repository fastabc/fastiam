package iam_test

import (
	"errors"
	"testing"
	"time"

	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/iam"
	"github.com/fastabc/fastiam/store/kv"
)

func TestKVLoginAndRevocationAcrossReopen(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC()
	backend := kv.NewMemoryBackend()
	open := func() *iam.AuthService {
		t.Helper()
		st, err := kv.Open(backend)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		svc, err := iam.NewAuthService(st, nil, fastTestAuthConfig(func() time.Time { return now }))
		if err != nil {
			t.Fatal(err)
		}
		return svc
	}
	in := domainid.LoginInput{RealmID: domainid.SystemRealmID, Identifier: "owner@example.test", Password: "AdminPass-2026!"}
	owner, _, err := open().BootstrapSystemOwner(ctx, in.Identifier, in.Password, "Owner")
	if err != nil {
		t.Fatal(err)
	}
	login, err := open().Login(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if p, _, err := open().AuthenticateSession(ctx, in.RealmID, login.Token); err != nil || p.AccountID != owner.ID {
		t.Fatalf("session after reopen: %v", err)
	}
	if _, _, err := open().AuthenticateSession(ctx, "other", login.Token); err == nil {
		t.Fatal("session accepted in a different realm")
	}
	if err := open().RevokeSession(ctx, in.RealmID, login.Session.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := open().AuthenticateSession(ctx, in.RealmID, login.Token); !errors.Is(err, iam.ErrSessionExpired) {
		t.Fatalf("revoked session: %v", err)
	}
	login, err = open().Login(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	now = login.Session.ExpiresAt
	if _, _, err := open().AuthenticateSession(ctx, in.RealmID, login.Token); !errors.Is(err, iam.ErrSessionExpired) {
		t.Fatalf("session at expiry: %v", err)
	}
	bad := in
	bad.Password = "wrong"
	limit := domainid.DefaultPasswordPolicy().MaxFailedAttempts
	for i := 1; i <= limit; i++ {
		want := iam.ErrInvalidCredentials
		if i == limit {
			want = iam.ErrAccountLocked
		}
		if _, err := open().Login(ctx, bad); !errors.Is(err, want) {
			t.Fatalf("attempt %d: %v, want %v", i, err, want)
		}
	}
	if _, err := open().Login(ctx, in); !errors.Is(err, iam.ErrAccountLocked) {
		t.Fatalf("account lock after reopen: %v", err)
	}
}
