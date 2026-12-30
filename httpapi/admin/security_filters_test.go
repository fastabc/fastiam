package admin

import (
	"context"
	"net/url"
	"slices"
	"testing"
	"time"

	da "github.com/fastabc/fastiam/domain/audit"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastkit/pagex"
)

func TestSecurityFiltersAndFacets(t *testing.T) {
	geoMap := map[string]*id.SessionGeo{
		"198.51.100.10": {Country: "China", CountryCode: "CN", City: "Shanghai"},
		"198.51.100.20": {Country: "China", CountryCode: "CN", City: "Beijing"},
		"203.0.113.30":  {Country: "Germany", CountryCode: "DE", City: "Frankfurt"},
	}
	f := newFixture(t, &Config{
		Mode: ModeMultiRealm,
		GeoLookup: func(ip string) *id.SessionGeo {
			return geoMap[ip]
		},
	})
	ctx := t.Context()
	base := time.Now().UTC().Truncate(time.Second)
	tOld := base.Add(-48 * time.Hour)
	tMid := base.Add(-12 * time.Hour)
	tNew := base.Add(-1 * time.Hour)

	if _, _, err := f.rt.Realms.SeedRealmIfAbsent(ctx, id.RealmSpec{ID: "biz", Name: "Biz", RootScopeID: "root", Boundary: []string{"app:docs.*"}}); err != nil {
		t.Fatal(err)
	}

	seenMid := tMid
	seenNew := tNew
	_, err := f.rt.Store.WithPolicyTx(ctx, func(tx store.Store) error {
		for _, ev := range []da.Event{
			{ID: "a-old", RealmID: id.SystemRealmID, ActorID: f.owner.ID, ActorName: "Owner", Action: "iam.old", IP: "198.51.100.10", OccurredAt: tOld},
			{ID: "a-mid", RealmID: id.SystemRealmID, ActorID: f.owner.ID, ActorName: "Owner", Action: "iam.mid", IP: "198.51.100.20", OccurredAt: tMid},
			{ID: "a-new", RealmID: id.SystemRealmID, ActorID: f.owner.ID, ActorName: "Owner", Action: "iam.new", IP: "203.0.113.30", OccurredAt: tNew},
			{ID: "a-biz", RealmID: "biz", ActorID: f.owner.ID, ActorName: "Owner", Action: "iam.biz", IP: "192.0.2.99", OccurredAt: tNew},
		} {
			if err := tx.AppendAudit(ctx, ev); err != nil {
				return err
			}
		}
		for _, ev := range []da.LoginEvent{
			{ID: "l-old", RealmID: id.SystemRealmID, AccountID: f.owner.ID, Identifier: "a@test", Method: "password", IP: "198.51.100.10", Result: da.LoginOutcomeSuccess, OccurredAt: tOld},
			{ID: "l-mid", RealmID: id.SystemRealmID, AccountID: f.owner.ID, Identifier: "b@test", Method: "password", IP: "198.51.100.20", Result: da.LoginOutcomeSuccess, OccurredAt: tMid},
			{ID: "l-new", RealmID: id.SystemRealmID, AccountID: f.owner.ID, Identifier: "c@test", Method: "password", IP: "203.0.113.30", Result: da.LoginOutcomeSuccess, OccurredAt: tNew},
		} {
			if err := tx.AppendLoginEvent(ctx, ev); err != nil {
				return err
			}
		}
		for _, s := range []id.Session{
			{ID: "s-sh", RealmID: id.SystemRealmID, AccountID: f.owner.ID, TokenHash: "h1", IP: "198.51.100.10", UserAgent: "Chrome", CreatedAt: tMid, LastSeenAt: &seenMid, ExpiresAt: base.Add(24 * time.Hour)},
			{ID: "s-de", RealmID: id.SystemRealmID, AccountID: f.owner.ID, TokenHash: "h2", IP: "203.0.113.30", UserAgent: "Firefox", CreatedAt: tNew, LastSeenAt: &seenNew, ExpiresAt: base.Add(24 * time.Hour)},
		} {
			if err := tx.CreateSession(ctx, s); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	strSlice := func(v any) []string {
		raw, ok := v.([]any)
		if !ok {
			t.Fatalf("expected JSON array, got %T (%v)", v, v)
		}
		out := make([]string, 0, len(raw))
		for _, item := range raw {
			out = append(out, item.(string))
		}
		return out
	}
	ids := func(path string) []string {
		rows := operation(t, f, "GET", path, nil, 200)["items"].([]any)
		out := make([]string, 0, len(rows))
		for _, r := range rows {
			out = append(out, r.(map[string]any)["id"].(string))
		}
		return out
	}

	sinceMid := url.QueryEscape(tMid.Format(time.RFC3339))
	untilMid := url.QueryEscape(tMid.Format(time.RFC3339))
	for _, basePath := range []string{"/audit", "/login-events", "/sessions"} {
		operation(t, f, "GET", basePath+"?since=not-a-date", nil, 400)
		operation(t, f, "GET", basePath+"?since="+url.QueryEscape(tNew.Format(time.RFC3339))+"&until="+url.QueryEscape(tOld.Format(time.RFC3339)), nil, 400)
		operation(t, f, "GET", basePath+"/filters?since=bad", nil, 400)
		operation(t, f, "GET", basePath+"/filters?since="+url.QueryEscape(tNew.Format(time.RFC3339))+"&until="+url.QueryEscape(tOld.Format(time.RFC3339)), nil, 400)
	}

	// Audit filters & facets
	if got := ids("/audit?since=" + sinceMid + "&until=" + untilMid); !slices.Equal(got, []string{"a-mid"}) {
		t.Fatalf("audit time range = %v", got)
	}
	if got := ids("/audit?ip=203.0.113.30"); !slices.Equal(got, []string{"a-new"}) {
		t.Fatalf("audit ip filter = %v", got)
	}
	if got := ids("/audit?country=CN"); !slices.Equal(got, []string{"a-mid", "a-old"}) {
		t.Fatalf("audit country code filter = %v", got)
	}
	if got := ids("/audit?country=China&city=Shanghai"); !slices.Equal(got, []string{"a-old"}) {
		t.Fatalf("audit country+city filter = %v", got)
	}
	facets := operation(t, f, "GET", "/audit/filters?since="+sinceMid+"&country=China", nil, 200)
	if countries := strSlice(facets["countries"]); !slices.Equal(countries, []string{"China", "Germany"}) {
		t.Fatalf("audit facets countries = %v", countries)
	}
	if cities := strSlice(facets["cities"]); !slices.Equal(cities, []string{"Beijing"}) {
		t.Fatalf("audit facets cities = %v", cities)
	}
	if ips := strSlice(facets["ips"]); !slices.Equal(ips, []string{"198.51.100.20"}) {
		t.Fatalf("audit facets ips = %v", ips)
	}
	// geo_tree remains unfiltered by country/city so tree pickers can switch across siblings.
	geoTree, _ := facets["geo_tree"].([]any)
	if len(geoTree) != 2 {
		t.Fatalf("audit facets geo_tree len = %d, want 2 (%v)", len(geoTree), facets["geo_tree"])
	}
	if first := geoTree[0].(map[string]any); first["country"] != "China" || first["country_code"] != "CN" || int(first["count"].(float64)) != 1 {
		t.Fatalf("audit facets geo_tree[0] = %v", first)
	}
	if second := geoTree[1].(map[string]any); second["country"] != "Germany" || int(second["count"].(float64)) != 1 {
		t.Fatalf("audit facets geo_tree[1] = %v", second)
	}

	// Login events filters & facets
	if got := ids("/login-events?country=Germany&city=Frankfurt"); !slices.Equal(got, []string{"l-new"}) {
		t.Fatalf("login-events geo filter = %v", got)
	}
	if got := ids("/login-events?ip=198.51.100.10"); !slices.Equal(got, []string{"l-old"}) {
		t.Fatalf("login-events ip filter = %v", got)
	}
	loginFacets := operation(t, f, "GET", "/login-events/filters", nil, 200)
	if ips := strSlice(loginFacets["ips"]); !slices.Equal(ips, []string{"198.51.100.10", "198.51.100.20", "203.0.113.30"}) {
		t.Fatalf("login facets ips = %v", ips)
	}
	loginGeoTree, _ := loginFacets["geo_tree"].([]any)
	if len(loginGeoTree) != 2 {
		t.Fatalf("login facets geo_tree len = %d, want 2 (%v)", len(loginGeoTree), loginFacets["geo_tree"])
	}
	if first := loginGeoTree[0].(map[string]any); first["country"] != "China" || int(first["count"].(float64)) != 2 {
		t.Fatalf("login facets geo_tree[0] = %v", first)
	} else if cities, _ := first["cities"].([]any); len(cities) != 2 {
		t.Fatalf("login facets geo_tree[0].cities = %v", cities)
	}

	// Sessions filters & facets
	if got := ids("/sessions?q=firefox"); !slices.Equal(got, []string{"s-de"}) {
		t.Fatalf("sessions q filter = %v", got)
	}
	if got := ids("/sessions?country=CN&city=Shanghai"); !slices.Equal(got, []string{"s-sh"}) {
		t.Fatalf("sessions geo filter = %v", got)
	}
	if got := ids("/sessions?since=" + url.QueryEscape(tNew.Format(time.RFC3339)) + "&until=" + url.QueryEscape(tNew.Format(time.RFC3339))); !slices.Equal(got, []string{"s-de"}) {
		t.Fatalf("sessions time filter = %v", got)
	}
	sessFacets := operation(t, f, "GET", "/sessions/filters?country=Germany", nil, 200)
	if countries := strSlice(sessFacets["countries"]); !slices.Equal(countries, []string{"China", "Germany"}) {
		t.Fatalf("session facets countries = %v", countries)
	}
	if cities := strSlice(sessFacets["cities"]); !slices.Equal(cities, []string{"Frankfurt"}) {
		t.Fatalf("session facets cities = %v", cities)
	}
	if ips := strSlice(sessFacets["ips"]); !slices.Equal(ips, []string{"203.0.113.30"}) {
		t.Fatalf("session facets ips = %v", ips)
	}
	sessGeoTree, _ := sessFacets["geo_tree"].([]any)
	if len(sessGeoTree) != 2 {
		t.Fatalf("session facets geo_tree len = %d, want 2 (%v)", len(sessGeoTree), sessFacets["geo_tree"])
	}
	if first := sessGeoTree[0].(map[string]any); first["country"] != "China" || int(first["count"].(float64)) != 1 {
		t.Fatalf("session facets geo_tree[0] = %v", first)
	} else if cities, _ := first["cities"].([]any); len(cities) != 1 {
		t.Fatalf("session facets geo_tree[0].cities = %v", cities)
	}

	// Permission & realm isolation on /filters endpoints
	acct := operation(t, f, "POST", "/accounts", map[string]any{"email": "sessonly@test.invalid", "display_name": "SessOnly"}, 201)
	if err := f.rt.Identity.SetPassword(ctx, id.SystemRealmID, acct["id"].(string), fixturePassword); err != nil {
		t.Fatal(err)
	}
	role := operation(t, f, "POST", "/roles", map[string]any{"scope_id": "root", "name": "Sessions Reader", "rules": map[string]string{"iam:sessions.read": "ALLOW"}}, 201)
	operation(t, f, "POST", "/bindings", map[string]any{"scope_id": "root", "role_id": role["id"], "subject_type": "account", "subject_id": acct["id"]}, 201)
	sess, err := f.rt.Identity.Login(ctx, id.LoginInput{RealmID: id.SystemRealmID, Identifier: "sessonly@test.invalid", Password: fixturePassword, HTTPS: true})
	if err != nil {
		t.Fatal(err)
	}
	limited := *f
	limited.token = sess.Token
	operation(t, &limited, "GET", "/sessions/filters", nil, 200)
	requireOperationCode(t, limited.do("GET", "/audit/filters", "", nil), 403, "ERR_FORBIDDEN")
	requireOperationCode(t, limited.do("GET", "/login-events/filters", "", nil), 403, "ERR_FORBIDDEN")

	w := f.do("GET", "/audit/filters", "", map[string]string{"X-FastUI-Realm": "biz"})
	if w.Code != 200 {
		t.Fatalf("biz realm audit filters = %d: %s", w.Code, w.Body.String())
	}
}

func TestSecurityGeoFilterZeroScanWithoutGeoLookup(t *testing.T) {
	f := newFixture(t, &Config{Mode: ModeSingleRealm})
	baseStore := f.rt.Store
	var auditCalls, loginCalls int
	wrap := &funcCountingStore{
		Store:   baseStore,
		onAudit: func() { auditCalls++ },
		onLogin: func() { loginCalls++ },
	}
	f.rt.Store = wrap
	for _, p := range []string{"/audit?country=US", "/login-events?country=US", "/login-events?country=US&q=alice"} {
		res := operation(t, f, "GET", p, nil, 200)
		items := res["items"].([]any)
		if len(items) != 0 || (res["total"] != nil && int(res["total"].(float64)) != 0) {
			t.Fatalf("%s expected empty result, got %+v", p, res)
		}
	}
	if auditCalls != 0 || loginCalls != 0 {
		t.Fatalf("expected 0 DB page calls without GeoLookup, got audit=%d login=%d", auditCalls, loginCalls)
	}
}

type funcCountingStore struct {
	store.Store
	onAudit func()
	onLogin func()
}

func (c *funcCountingStore) WithSnapshot(ctx context.Context, fn func(store.Store) error) error {
	return c.Store.WithSnapshot(ctx, func(tx store.Store) error {
		return fn(&funcCountingStore{Store: tx, onAudit: c.onAudit, onLogin: c.onLogin})
	})
}

func (c *funcCountingStore) PageAudits(ctx context.Context, f store.AuditEventFilter) (pagex.Page[da.Event], error) {
	c.onAudit()
	return c.Store.PageAudits(ctx, f)
}

func (c *funcCountingStore) PageLoginEvents(ctx context.Context, f store.LoginEventFilter) (pagex.Page[da.LoginEvent], error) {
	c.onLogin()
	return c.Store.PageLoginEvents(ctx, f)
}
