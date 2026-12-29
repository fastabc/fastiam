package admin

import (
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastiam/domain"
	id "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/store"
)

const (
	maxFilterScanRows = 5000
	filterScanPage    = 500
	maxFacetValues    = 200
)

type securityQuery struct {
	q       string
	ip      string
	city    string
	country string
	since   *time.Time
	until   *time.Time
}

type securityFilterOptions struct {
	IPs       []string `json:"ips"`
	Countries []string `json:"countries"`
	Cities    []string `json:"cities"`
	Truncated bool     `json:"truncated,omitempty"`
}

func parseSecurityQuery(q url.Values) (securityQuery, error) {
	out := securityQuery{
		q:       strings.TrimSpace(q.Get("q")),
		city:    strings.TrimSpace(q.Get("city")),
		country: strings.TrimSpace(q.Get("country")),
	}
	if rawIP := strings.TrimSpace(q.Get("ip")); rawIP != "" {
		addr, err := netip.ParseAddr(rawIP)
		if err != nil || addr.Zone() != "" {
			return securityQuery{}, domain.ErrInvalid
		}
		out.ip = addr.Unmap().String()
	}
	if raw := strings.TrimSpace(q.Get("since")); raw != "" {
		t, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return securityQuery{}, domain.ErrInvalid
		}
		u := t.UTC()
		out.since = &u
	}
	if raw := strings.TrimSpace(q.Get("until")); raw != "" {
		t, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return securityQuery{}, domain.ErrInvalid
		}
		u := t.UTC()
		out.until = &u
	}
	if out.since != nil && out.until != nil && out.since.After(*out.until) {
		return securityQuery{}, domain.ErrInvalid
	}
	return out, nil
}

func lookupGeoCached(cache map[string]*id.SessionGeo, lookup func(string) *id.SessionGeo, ip string) *id.SessionGeo {
	clean := strings.TrimSpace(ip)
	if lookup == nil || clean == "" {
		return nil
	}
	if geo, ok := cache[clean]; ok {
		return geo
	}
	geo := lookup(clean)
	cache[clean] = geo
	return geo
}

func geoCountryLabel(geo *id.SessionGeo) string {
	if geo == nil {
		return ""
	}
	if c := strings.TrimSpace(geo.Country); c != "" {
		return c
	}
	return strings.TrimSpace(geo.CountryCode)
}

func matchesGeo(geo *id.SessionGeo, country, city string) bool {
	if country == "" && city == "" {
		return true
	}
	if geo == nil {
		return false
	}
	if country != "" && !strings.EqualFold(strings.TrimSpace(geo.Country), country) && !strings.EqualFold(strings.TrimSpace(geo.CountryCode), country) {
		return false
	}
	if city != "" && !strings.EqualFold(strings.TrimSpace(geo.City), city) {
		return false
	}
	return true
}

func matchesTimeRange(t time.Time, since, until *time.Time) bool {
	if since != nil && t.Before(*since) {
		return false
	}
	if until != nil && t.After(*until) {
		return false
	}
	return true
}

func sessionActivityTime(s id.Session) time.Time {
	if s.LastSeenAt != nil && s.LastSeenAt.After(s.CreatedAt) {
		return *s.LastSeenAt
	}
	return s.CreatedAt
}

type facetCollector struct {
	ips       map[string]struct{}
	countries map[string]struct{}
	cities    map[string]struct{}
}

func newFacetCollector() facetCollector {
	return facetCollector{
		ips:       make(map[string]struct{}),
		countries: make(map[string]struct{}),
		cities:    make(map[string]struct{}),
	}
}

func (fc *facetCollector) add(ip string, geo *id.SessionGeo, filterCountry, filterCity string) {
	if c := geoCountryLabel(geo); c != "" {
		fc.countries[c] = struct{}{}
	}
	if geo != nil && (filterCountry == "" || matchesGeo(geo, filterCountry, "")) {
		if city := strings.TrimSpace(geo.City); city != "" {
			fc.cities[city] = struct{}{}
		}
	}
	if cleanIP := strings.TrimSpace(ip); cleanIP != "" && matchesGeo(geo, filterCountry, filterCity) {
		fc.ips[cleanIP] = struct{}{}
	}
}

func sortedFacetSlice(set map[string]struct{}) ([]string, bool) {
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	slices.Sort(out)
	truncated := len(out) > maxFacetValues
	if truncated {
		out = out[:maxFacetValues]
	}
	return out, truncated
}

func (fc *facetCollector) finalize(scanTruncated bool) securityFilterOptions {
	ips, t1 := sortedFacetSlice(fc.ips)
	countries, t2 := sortedFacetSlice(fc.countries)
	cities, t3 := sortedFacetSlice(fc.cities)
	return securityFilterOptions{
		IPs:       ips,
		Countries: countries,
		Cities:    cities,
		Truncated: scanTruncated || t1 || t2 || t3,
	}
}

func (c *request) listSessionFilters() (any, error) {
	sf, err := parseSecurityQuery(c.query)
	if err != nil {
		return nil, err
	}
	list, err := c.activeSessions(c.query.Get("account_id"))
	if err != nil {
		return nil, err
	}
	geoCache := make(map[string]*id.SessionGeo)
	fc := newFacetCollector()
	for _, s := range list {
		if !matchesTimeRange(sessionActivityTime(s), sf.since, sf.until) {
			continue
		}
		geo := lookupGeoCached(geoCache, c.cfg.GeoLookup, s.IP)
		fc.add(s.IP, geo, sf.country, sf.city)
	}
	return fc.finalize(false), nil
}

func (c *request) listAuditFilters() (any, error) {
	sf, err := parseSecurityQuery(c.query)
	if err != nil {
		return nil, err
	}
	geoCache := make(map[string]*id.SessionGeo)
	fc := newFacetCollector()
	truncated := false
	for offset, scanned := 0, 0; ; {
		if scanned >= maxFilterScanRows {
			truncated = true
			break
		}
		if err := c.ctx.Err(); err != nil {
			return nil, err
		}
		page, err := c.tx.PageAudits(c.ctx, store.AuditEventFilter{
			RealmID: c.realm.ID,
			Since:   sf.since,
			Until:   sf.until,
			Limit:   filterScanPage,
			Offset:  offset,
		})
		if err != nil {
			return nil, err
		}
		for _, ev := range page.Items {
			geo := lookupGeoCached(geoCache, c.cfg.GeoLookup, ev.IP)
			fc.add(ev.IP, geo, sf.country, sf.city)
		}
		scanned += len(page.Items)
		offset += len(page.Items)
		if len(page.Items) == 0 || offset >= page.Total {
			break
		}
	}
	return fc.finalize(truncated), nil
}

func (c *request) listLoginEventFilters() (any, error) {
	sf, err := parseSecurityQuery(c.query)
	if err != nil {
		return nil, err
	}
	geoCache := make(map[string]*id.SessionGeo)
	fc := newFacetCollector()
	truncated := false
	for offset, scanned := 0, 0; ; {
		if scanned >= maxFilterScanRows {
			truncated = true
			break
		}
		if err := c.ctx.Err(); err != nil {
			return nil, err
		}
		page, err := c.tx.PageLoginEvents(c.ctx, store.LoginEventFilter{
			RealmID: c.realm.ID,
			Since:   sf.since,
			Until:   sf.until,
			Limit:   filterScanPage,
			Offset:  offset,
		})
		if err != nil {
			return nil, err
		}
		for _, ev := range page.Items {
			geo := lookupGeoCached(geoCache, c.cfg.GeoLookup, ev.IP)
			fc.add(ev.IP, geo, sf.country, sf.city)
		}
		scanned += len(page.Items)
		offset += len(page.Items)
		if len(page.Items) == 0 || offset >= page.Total {
			break
		}
	}
	return fc.finalize(truncated), nil
}
