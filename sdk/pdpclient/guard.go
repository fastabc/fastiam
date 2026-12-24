package pdpclient

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	pb "github.com/fastabc/fastiam/api/gen/authzv1"
	"google.golang.org/protobuf/proto"
)

type Mode string

const (
	ModeLocal   Mode = "local"
	ModeShadow  Mode = "shadow"
	ModeEnforce Mode = "enforce"
)

type Checker interface {
	Check(context.Context, string, *pb.CheckRequest) (*pb.CheckResponse, error)
}

type ShadowEvent struct {
	LocalAllowed, RemoteAllowed, Unavailable, Dropped bool
}

type GuardOptions struct {
	Mode           Mode
	Client         Checker
	Local          func(*http.Request) (bool, error)
	Resolve        func(*http.Request) (*pb.CheckRequest, error)
	Timeout        time.Duration
	DecisionHeader string // defaults to DefaultDecisionHeader ("X-FastIAM-Decision-ID")
	Observe        func(ShadowEvent)
}

// Guard enforces ModeLocal, non-blocking ModeShadow (16-slot queue), or fail-closed ModeEnforce.
func Guard(o GuardOptions) (func(http.Handler) http.Handler, error) {
	if o.Timeout < 0 {
		return nil, ErrInvalid
	}
	if o.Timeout == 0 {
		o.Timeout = 50 * time.Millisecond
	}
	header := strings.TrimSpace(o.DecisionHeader)
	if header == "" {
		header = DefaultDecisionHeader
	}
	local := o.Mode == ModeLocal || o.Mode == ModeShadow
	if (!local && o.Mode != ModeEnforce) || (local && o.Local == nil) || (o.Mode != ModeLocal && (o.Client == nil || o.Resolve == nil)) || (o.Mode == ModeShadow && o.Observe == nil) {
		return nil, ErrInvalid
	}
	slots := make(chan struct{}, 16)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if local {
				allowed, err := o.Local(r)
				if err != nil {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				if o.Mode == ModeShadow {
					q, token, err := query(o, r)
					if err != nil {
						o.Observe(ShadowEvent{LocalAllowed: allowed, Unavailable: true})
					} else {
						select {
						case slots <- struct{}{}:
							snapshot := proto.CloneOf(q)
							go func() {
								defer func() {
									<-slots
									if rec := recover(); rec != nil {
										func() {
											defer func() { _ = recover() }()
											o.Observe(ShadowEvent{LocalAllowed: allowed, Unavailable: true})
										}()
									}
								}()
								ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
								defer cancel()
								out, err := o.Client.Check(ctx, token, snapshot)
								failed := err != nil || ctx.Err() != nil || !verified(out, snapshot.AtLeastRevision)
								o.Observe(ShadowEvent{LocalAllowed: allowed, RemoteAllowed: !failed && out.Decision == pb.Decision_DECISION_ALLOW, Unavailable: failed})
							}()
						default:
							o.Observe(ShadowEvent{LocalAllowed: allowed, Dropped: true})
						}
					}
				}
				if !allowed {
					w.WriteHeader(http.StatusForbidden)
					return
				}
			} else {
				q, token, err := query(o, r)
				if err != nil {
					fail(w, err)
					return
				}
				ctx, cancel := context.WithTimeout(r.Context(), o.Timeout)
				defer cancel()
				out, err := o.Client.Check(ctx, token, q)
				if err != nil {
					fail(w, err)
					return
				}
				if ctx.Err() != nil || !verified(out, q.AtLeastRevision) {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.Header().Set(header, out.DecisionId)
				if out.Decision != pb.Decision_DECISION_ALLOW {
					w.WriteHeader(http.StatusForbidden)
					return
				}
			}
			if r.Context().Err() != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
		})
	}, nil
}

func fail(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrUnauthorized) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.WriteHeader(http.StatusServiceUnavailable)
}

func query(o GuardOptions, r *http.Request) (*pb.CheckRequest, string, error) {
	hs := r.Header.Values("Authorization")
	if len(hs) != 1 {
		return nil, "", ErrUnauthorized
	}
	raw := strings.TrimSpace(hs[0])
	scheme, tok, ok := strings.Cut(raw, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return nil, "", ErrUnauthorized
	}
	tok = strings.TrimSpace(tok)
	if !validToken(tok) {
		return nil, "", ErrUnauthorized
	}
	q, err := o.Resolve(r)
	if err != nil {
		return nil, "", err
	}
	if !valid(tok, q) {
		return nil, "", ErrInvalid
	}
	return q, tok, nil
}
