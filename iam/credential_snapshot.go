package iam

import (
	"context"
	"net/http"
	"time"

	domainid "github.com/fastabc/fastiam/domain/identity"
	storage "github.com/fastabc/fastiam/store"
)

// credentialRead belongs to one verification inside a caller's read-only
// snapshot. It never escapes to request context, modules or write commands.
type credentialRead struct {
	storage.Store
	activity storage.Store
	realm    domainid.Realm
	account  domainid.Account
	touch    func()
}

func (r *credentialRead) GetRealm(ctx context.Context, id string) (domainid.Realm, error) {
	if id != "" && r.realm.ID == id {
		return r.realm, nil
	}
	rm, err := r.Store.GetRealm(ctx, id)
	if err == nil {
		r.realm = rm
	}
	return rm, err
}
func (r *credentialRead) GetAccount(ctx context.Context, realm, id string) (domainid.Account, error) {
	acc, err := r.Store.GetAccount(ctx, realm, id)
	if err == nil {
		r.account = acc
	}
	return acc, err
}
func (r *credentialRead) TouchSession(ctx context.Context, id string, at, cutoff time.Time) error {
	st := r.activity
	r.touch = func() { _ = st.TouchSession(ctx, id, at, cutoff) }
	return nil
}
func (r *credentialRead) TouchCredentialUsage(ctx context.Context, id string, at, cutoff time.Time) error {
	st := r.activity
	r.touch = func() { _ = st.TouchCredentialUsage(ctx, id, at, cutoff) }
	return nil
}

// AuthenticateOnSnapshot uses the normal cookie/bearer precedence, binding
// and lockout checks. Only run the optional activity update after releasing
// the read transaction, including on single-connection SQLite pools.
func (s *AuthService) AuthenticateOnSnapshot(r *http.Request, tx storage.Store, realms domainid.RealmSet) (domainid.Principal, domainid.Account, bool, func(), error) {
	view := &credentialRead{Store: tx, activity: s.store}
	p, present, err := s.authenticateAllowedRealms(r, view, realms)
	if err != nil || !present {
		return domainid.Principal{}, domainid.Account{}, present, nil, err
	}
	return p, view.account, true, view.touch, nil
}
