package iam

import (
	"context"
	"strings"

	domainid "github.com/fastabc/fastiam/domain/identity"
)

// SessionBindingResolver decouples session binding keys and host-only cookie names
// from host tenancy/site models.
type SessionBindingResolver interface {
	BindingKey(ctx context.Context) string
	CookieName(ctx context.Context, realm domainid.Realm, https bool) string
}

// RealmPriorityResolver optionally supplies ordered realm IDs to try first
// when authenticating cookie-bearing requests against a multi-realm allowlist.
type RealmPriorityResolver interface {
	PreferredRealms(ctx context.Context) []string
}

// DefaultSessionBindingResolver returns a deterministic host-only cookie name and
// binding key ("default" when DefaultBindingKey is empty).
type DefaultSessionBindingResolver struct {
	DefaultBindingKey string
	CookiePrefix      string // default: "iam_"
}

// BindingKey returns the configured default binding key ("default" if empty).
func (d DefaultSessionBindingResolver) BindingKey(context.Context) string {
	if k := strings.TrimSpace(d.DefaultBindingKey); k != "" {
		return k
	}
	return "default"
}

// CookieName returns "__Host-<base>" on HTTPS or "_<base>" on plain HTTP.
func (d DefaultSessionBindingResolver) CookieName(_ context.Context, realm domainid.Realm, https bool) string {
	var base string
	if cn := strings.TrimSpace(realm.SessionPolicy.CookieName); cn != "" {
		base = strings.TrimPrefix(cn, "__Host-")
		base = strings.TrimPrefix(base, "_")
	} else {
		prefix := strings.TrimSpace(d.CookiePrefix)
		if prefix == "" {
			prefix = "iam_"
		}
		base = prefix + realm.ID + "_session"
	}
	if https {
		return "__Host-" + base
	}
	return "_" + base
}

func resolveBindingKey(ctx context.Context, r SessionBindingResolver) string {
	if r != nil {
		if k := strings.TrimSpace(r.BindingKey(ctx)); k != "" {
			return k
		}
	}
	return DefaultSessionBindingResolver{}.BindingKey(ctx)
}

func resolveCookieName(ctx context.Context, r SessionBindingResolver, rm domainid.Realm, https bool) string {
	if r != nil {
		if name := strings.TrimSpace(r.CookieName(ctx, rm, https)); name != "" {
			if https && !strings.HasPrefix(name, "__Host-") {
				base := strings.TrimPrefix(name, "_")
				return "__Host-" + base
			}
			return name
		}
	}
	return DefaultSessionBindingResolver{}.CookieName(ctx, rm, https)
}
