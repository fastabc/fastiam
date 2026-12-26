package iam

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/fastabc/fastiam/authkit/ldap"
	"github.com/fastabc/fastiam/authkit/oauth2"
	"github.com/fastabc/fastiam/authkit/password"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/memory"
)

type provisionBarrier struct {
	store.Store
	entered chan struct{}
	release chan struct{}
}

func (s *provisionBarrier) WithPolicyTx(ctx context.Context, f func(store.Store) error) (int64, error) {
	s.entered <- struct{}{}
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-s.release:
		return s.Store.WithPolicyTx(ctx, f)
	}
}

func TestConcurrentExternalAccountProvisioning(t *testing.T) {
	for _, kind := range []string{"oauth", "ldap"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			st := &provisionBarrier{Store: memory.New(), entered: make(chan struct{}, 2), release: make(chan struct{})}
			rm := domainid.Realm{ID: "example", Enabled: true, RootScopeID: "root"}
			if err := st.CreateRealm(ctx, rm); err != nil {
				t.Fatal(err)
			}
			before, err := st.PolicyVersion(ctx)
			if err != nil {
				t.Fatal(err)
			}
			svc, err := NewAuthService(st, nil, AuthConfig{SigningSecret: []byte("0123456789abcdef0123456789abcdef"), Hasher: password.PBKDF2Hasher{Iterations: password.MinPBKDF2Iterations}})
			if err != nil {
				t.Fatal(err)
			}
			idp := domainid.IdentityProvider{ID: kind, Enabled: true, AutoRegister: true}
			ids := make([]string, 2)
			errs := make([]error, 2)
			var wg sync.WaitGroup
			for i := range 2 {
				wg.Go(func() {
					if kind == "oauth" {
						ids[i], errs[i] = svc.lookupOrProvisionOAuthAccount(ctx, rm, idp, oauth2.ExternalProfile{Issuer: "example", Subject: "employee-01", Email: "employee@example.test"})
					} else {
						acc, err := svc.resolveOrProvisionLDAPAccount(ctx, rm, idp, "example", ldap.UserInfo{Subject: "employee-01", Email: "employee@example.test"})
						ids[i], errs[i] = acc.ID, err
					}
				})
			}
			// Both lookups observed the identity before either transaction started.
			for range 2 {
				select {
				case <-st.entered:
				case <-ctx.Done():
					t.Fatal("timed out waiting for both provisioning attempts")
				}
			}
			close(st.release)
			wg.Wait()
			if errs[0] != nil || errs[1] != nil || ids[0] == "" || ids[0] != ids[1] {
				t.Fatalf("accounts=%v errors=%v", ids, errs)
			}
			page, err := st.PageAccounts(ctx, store.AccountFilter{RealmID: rm.ID, Limit: 2})
			if err != nil || len(page.Items) != 1 || page.Items[0].ID != ids[0] {
				t.Fatalf("accounts=%v err=%v", page.Items, err)
			}
			after, err := st.PolicyVersion(ctx)
			if err != nil || after != before+1 {
				t.Fatalf("revision %d -> %d, err=%v: expected one registration", before, after, err)
			}
		})
	}
}
