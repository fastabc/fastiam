package domain_test

import (
	"errors"
	"testing"

	"github.com/fastabc/fastiam/domain"
	domainid "github.com/fastabc/fastiam/domain/identity"
)

func TestBusinessBoundaryWildcardBlocksExtraReservedResource(t *testing.T) {
	extra := []string{"billing:secret."}
	for _, pat := range []string{"*", "billing:*", "billing:secret.*", "billing:secret.read"} {
		if !domain.IsPlatformReservedWith(pat, extra) {
			t.Fatalf("expected %q to touch extra reserved prefix %v", pat, extra)
		}
		if _, err := domain.ValidateBusinessBoundaryWith([]string{pat}, extra); !errors.Is(err, domain.ErrPlatformReservedPermission) {
			t.Fatalf("ValidateBusinessBoundaryWith(%q) = %v, want ErrPlatformReservedPermission", pat, err)
		}
	}
	if domain.IsPlatformReservedWith("billing:invoices.*", extra) {
		t.Fatal("unrelated resource billing:invoices.* should not be marked reserved")
	}
	if _, err := domain.ValidateBusinessBoundaryWith([]string{"billing:invoices.*"}, extra); err != nil {
		t.Fatalf("valid business boundary rejected: %v", err)
	}
}

func TestEffectiveAdminStateUnknownFailsClosed(t *testing.T) {
	if got := (domainid.Account{AdminState: "suspended"}).EffectiveAdminState(); got != domainid.AccountAdminDisabled {
		t.Fatalf("unknown AdminState = %q, want %q", got, domainid.AccountAdminDisabled)
	}
	if got := (domainid.Account{}).EffectiveAdminState(); got != domainid.AccountAdminEnabled {
		t.Fatalf("empty AdminState = %q, want %q", got, domainid.AccountAdminEnabled)
	}
}
