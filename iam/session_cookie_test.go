package iam

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	domainid "github.com/fastabc/fastiam/domain/identity"
)

func TestSessionCookieAcceptsOnlyCanonicalNames(t *testing.T) {
	rm := domainid.Realm{ID: "workspace", SessionPolicy: domainid.SessionPolicy{CookieName: "workspace"}}
	for _, tc := range []struct {
		name  string
		https bool
		want  string
	}{
		{"workspace", false, ""},
		{"workspace", true, ""},
		{"_workspace", false, "session"},
		{"_workspace", true, ""},
		{"__Host-workspace", true, "session"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(&http.Cookie{Name: tc.name, Value: "session"})
		if got := readSessionCookie(context.Background(), req, nil, rm, tc.https); got != tc.want {
			t.Errorf("name=%q https=%v: got %q want %q", tc.name, tc.https, got, tc.want)
		}
	}
}
