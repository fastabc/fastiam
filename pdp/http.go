package pdp

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/fastabc/fastiam/pdp/decision"
	"github.com/fastabc/fastkit/httpx"
)

const (
	// DecisionIDHeader is the canonical decision correlation header emitted by PDP forward auth.
	DecisionIDHeader = "X-FastIAM-Decision-ID"
	// LegacyDecisionIDHeader is optionally emitted alongside DecisionIDHeader during migrations.
	LegacyDecisionIDHeader = "X-FastDash-Decision-ID"
)

type routeKey struct{ uri, method, path string }

// Handler returns the fail-closed mTLS HTTP PDP handler serving:
//   - POST /api/v1/pdp/check
//   - POST /api/v1/pdp/batch-check
//   - GET  /api/v1/pdp/forward
func (s *DecisionService) Handler(routes ...decision.ForwardRoute) (http.Handler, error) {
	if s == nil || s.authority == nil {
		return nil, decision.ErrInvalid
	}
	forward := make(map[routeKey]decision.CheckInput, len(routes))
	for _, r := range routes {
		if !decision.ValidWorkloadURI(r.URI) || r.Method == "" || !strings.HasPrefix(r.Path, "/") || path.Clean(r.Path) != r.Path || !r.Target.Valid() {
			return nil, decision.ErrInvalid
		}
		k := routeKey{uri: r.URI, method: r.Method, path: r.Path}
		if _, found := forward[k]; found {
			return nil, decision.ErrInvalid
		}
		forward[k] = r.Target
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		uri, err := decision.VerifiedURI(r.TLS)
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		token, err := decision.Bearer(r.Header.Values("Authorization"))
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/pdp/forward" {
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
			out, err := s.Check(r.Context(), uri, token, q)
			if err != nil {
				w.WriteHeader(statusFor(err))
				return
			}
			w.Header().Set(DecisionIDHeader, out.DecisionID)
			if s.legacyDecisionHeader {
				w.Header().Set(LegacyDecisionIDHeader, out.DecisionID)
			}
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
		if typ, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); typ != "application/json" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, decision.MaxMessageBytes))
		decoder.DisallowUnknownFields()
		var batch struct {
			Checks []decision.CheckInput `json:"checks"`
		}
		single := r.URL.Path == "/api/v1/pdp/check"
		if single {
			batch.Checks = make([]decision.CheckInput, 1)
			err = decoder.Decode(&batch.Checks[0])
		} else {
			err = decoder.Decode(&batch)
		}
		if err != nil || decoder.Decode(new(any)) != io.EOF {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		results, err := s.BatchCheck(r.Context(), uri, token, batch.Checks)
		if err != nil {
			w.WriteHeader(statusFor(err))
			return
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
