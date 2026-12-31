package pdp

import (
	"errors"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/fastabc/fastiam/pdp/decision"
	"github.com/fastabc/fastkit/httpx"
	"github.com/fastabc/fastkit/jsonx"
)

const (
	// DecisionIDHeader is the canonical decision correlation header emitted by PDP forward auth.
	DecisionIDHeader = "X-FastIAM-Decision-ID"
)

type routeKey struct{ uri, method, path string }

type httpConfig struct {
	routes         []decision.ForwardRoute
	trustedDomains []string
	invalid        bool
}

// HTTPOption configures NewHTTPHandler.
type HTTPOption func(*httpConfig)

// WithForwardRoutes configures pre-registered forward-auth routes.
func WithForwardRoutes(routes ...decision.ForwardRoute) HTTPOption {
	copied := make([]decision.ForwardRoute, len(routes))
	for i, r := range routes {
		r.Target.ResourceAttributes = maps.Clone(r.Target.ResourceAttributes)
		copied[i] = r
	}
	return func(c *httpConfig) {
		c.routes = append(c.routes, copied...)
	}
}

// WithHTTPTrustedDomains restricts accepted SPIFFE workload trust domains.
func WithHTTPTrustedDomains(domains ...string) HTTPOption {
	domains = slices.Clone(domains)
	return func(c *httpConfig) {
		if len(domains) == 0 {
			c.invalid = true
		}
		for _, d := range domains {
			clean := strings.ToLower(strings.TrimSpace(d))
			if strings.ContainsAny(clean, "/:?#@") || !decision.ValidWorkloadURI("spiffe://"+clean+"/workload") {
				c.invalid = true
				continue
			}
			if !slices.Contains(c.trustedDomains, clean) {
				c.trustedDomains = append(c.trustedDomains, clean)
			}
		}
	}
}

// Handler returns the fail-closed mTLS HTTP PDP handler serving:
//   - POST /api/v1/pdp/check
//   - POST /api/v1/pdp/batch-check
//   - GET  /api/v1/pdp/forward
func (s *DecisionService) Handler(routes ...decision.ForwardRoute) (http.Handler, error) {
	if s == nil || s.authority == nil {
		return nil, decision.ErrInvalid
	}
	return NewHTTPHandler(s, WithForwardRoutes(routes...))
}

func validCheckOutput(d decision.CheckOutput, floor int64) bool {
	return (d.Decision == decision.Allow || d.Decision == decision.Deny) &&
		d.EvaluatedRevision >= floor &&
		d.DecisionID != "" && len(d.DecisionID) <= 128 && !strings.ContainsAny(d.DecisionID, "\r\n")
}

// NewHTTPHandler constructs a fail-closed mTLS HTTP PDP handler over any decision.Decider
// (including ObserveDecider).
func NewHTTPHandler(decider decision.Decider, opts ...HTTPOption) (http.Handler, error) {
	if decider == nil {
		return nil, decision.ErrInvalid
	}
	var cfg httpConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.invalid {
		return nil, decision.ErrInvalid
	}
	decodeOptions := httpx.WithJSONOptions(jsonx.StrictObject(0))
	forward := make(map[routeKey]decision.CheckInput, len(cfg.routes))
	for _, r := range cfg.routes {
		if !decision.ValidWorkloadURI(r.URI) || r.Method == "" || !strings.HasPrefix(r.Path, "/") || path.Clean(r.Path) != r.Path || !r.Target.Valid() {
			return nil, decision.ErrInvalid
		}
		k := routeKey{uri: r.URI, method: r.Method, path: r.Path}
		if _, found := forward[k]; found {
			return nil, decision.ErrInvalid
		}
		r.Target.ResourceAttributes = maps.Clone(r.Target.ResourceAttributes)
		forward[k] = r.Target
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		uri, err := decision.VerifiedURI(r.TLS)
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if len(cfg.trustedDomains) > 0 {
			rest := strings.TrimPrefix(uri, "spiffe://")
			domainPart, _, _ := strings.Cut(rest, "/")
			if !slices.Contains(cfg.trustedDomains, strings.ToLower(domainPart)) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		token, err := decision.Bearer(r.Header.Values("Authorization"))
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/api/v1/pdp/forward" {
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			methods, paths := r.Header.Values("X-Forwarded-Method"), r.Header.Values("X-Forwarded-Uri")
			if len(methods) != 1 || len(paths) != 1 || len(paths[0]) > 4096 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			target, err := url.ParseRequestURI(paths[0])
			if err != nil || target.IsAbs() || target.Host != "" || target.RawPath != "" || path.Clean(target.Path) != target.Path {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			q, ok := forward[routeKey{uri: uri, method: methods[0], path: target.Path}]
			if !ok {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			// Each decider invocation owns its input; keep the route template immutable.
			q.ResourceAttributes = maps.Clone(q.ResourceAttributes)
			if r.Context().Err() != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			out, err := decider.Check(r.Context(), uri, token, q)
			if r.Context().Err() != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if err != nil {
				w.WriteHeader(statusFor(err))
				return
			}
			if !validCheckOutput(out, q.AtLeastRevision) {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set(DecisionIDHeader, out.DecisionID)
			if out.Decision != decision.Allow {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path != "/api/v1/pdp/check" && r.URL.Path != "/api/v1/pdp/batch-check" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		// Content-Type is a singleton: do not let header ordering select the decoder.
		types := r.Header.Values("Content-Type")
		if len(types) != 1 {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		if typ, _, mediaErr := mime.ParseMediaType(types[0]); mediaErr != nil || typ != "application/json" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		var batch struct {
			Checks []decision.CheckInput `json:"checks"`
		}
		single := r.URL.Path == "/api/v1/pdp/check"
		if single {
			batch.Checks = make([]decision.CheckInput, 1)
			err = httpx.DecodeJSON(w, r, decision.MaxMessageBytes, &batch.Checks[0], decodeOptions)
		} else {
			err = httpx.DecodeJSON(w, r, decision.MaxMessageBytes, &batch, decodeOptions)
		}
		if err != nil {
			if errors.Is(err, httpx.ErrBodyTooLarge) {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if len(batch.Checks) == 0 || len(batch.Checks) > decision.MaxBatchItems {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var floor int64
		for _, q := range batch.Checks {
			if !q.Valid() {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			floor = max(floor, q.AtLeastRevision)
		}
		if r.Context().Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		results, err := decider.BatchCheck(r.Context(), uri, token, batch.Checks)
		if r.Context().Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			w.WriteHeader(statusFor(err))
			return
		}
		if len(results) != len(batch.Checks) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		for _, d := range results {
			if !validCheckOutput(d, floor) || d.EvaluatedRevision != results[0].EvaluatedRevision {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		if single {
			_ = httpx.WriteJSON(w, http.StatusOK, results[0])
			return
		}
		_ = httpx.WriteJSON(w, http.StatusOK, struct {
			Results []decision.CheckOutput `json:"results"`
		}{Results: results})
	}), nil
}

func statusFor(err error) int {
	switch {
	case errors.Is(err, decision.ErrUnauthorized):
		return http.StatusUnauthorized
	case errors.Is(err, decision.ErrForbidden):
		return http.StatusForbidden
	case errors.Is(err, decision.ErrInvalid):
		return http.StatusBadRequest
	default:
		return http.StatusServiceUnavailable
	}
}
