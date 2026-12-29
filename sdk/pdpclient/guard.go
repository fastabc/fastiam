package pdpclient

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	pb "github.com/fastabc/fastiam/api/gen/authzv1"
	"github.com/fastabc/fastkit/httpx"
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
	// Observe receives best-effort shadow events off the request path. It may
	// be called concurrently and out of order; events are dropped if observer
	// capacity is full.
	Observe func(ShadowEvent)
}

// Guard enforces ModeLocal, asynchronous ModeShadow (up to 16 active checks
// and 16 active observations), or fail-closed ModeEnforce. Local and Resolve
// callbacks run on the request path.
func Guard(o GuardOptions) (func(http.Handler) http.Handler, error) {
	if o.Timeout < 0 {
		return nil, ErrInvalid
	}
	if o.Timeout == 0 {
		if o.Mode == ModeEnforce {
			o.Timeout = 2 * time.Second
		} else {
			o.Timeout = 50 * time.Millisecond
		}
	}
	header := strings.TrimSpace(o.DecisionHeader)
	if header == "" {
		header = DefaultDecisionHeader
	}
	local := o.Mode == ModeLocal || o.Mode == ModeShadow
	if (!local && o.Mode != ModeEnforce) || (local && o.Local == nil) || (o.Mode != ModeLocal && (o.Client == nil || o.Resolve == nil)) || (o.Mode == ModeShadow && o.Observe == nil) {
		return nil, ErrInvalid
	}
	var slots, observations chan struct{}
	if o.Mode == ModeShadow {
		slots = make(chan struct{}, 16)
		observations = make(chan struct{}, 16)
	}
	emit := func(event ShadowEvent) {
		select {
		case observations <- struct{}{}:
			go func() {
				defer func() { <-observations }()
				defer func() { _ = recover() }()
				o.Observe(event)
			}()
		default:
			// Observability cannot delay local authorization or create unbounded work.
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if local {
				allowed, err := o.Local(r)
				if err != nil {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				if o.Mode == ModeShadow {
					q, token, err := shadowQuery(o, r)
					if err != nil {
						emit(ShadowEvent{LocalAllowed: allowed, Unavailable: true})
					} else {
						select {
						case slots <- struct{}{}:
							snapshot := proto.CloneOf(q)
							go func() {
								defer func() { <-slots }()
								event := ShadowEvent{LocalAllowed: allowed, Unavailable: true}
								defer func() {
									_ = recover() // checker panic leaves the default unavailable event
									emit(event)
								}()
								ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
								defer cancel()
								floor := snapshot.AtLeastRevision
								out, err := o.Client.Check(ctx, token, snapshot)
								event.Unavailable = err != nil || ctx.Err() != nil || !verified(out, floor)
								event.RemoteAllowed = !event.Unavailable && out.Decision == pb.Decision_DECISION_ALLOW
							}()
						default:
							emit(ShadowEvent{LocalAllowed: allowed, Dropped: true})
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
				floor := q.AtLeastRevision
				out, err := o.Client.Check(ctx, token, q)
				if err != nil {
					fail(w, err)
					return
				}
				if ctx.Err() != nil || !verified(out, floor) {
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
	tok := httpx.ExtractBearerToken(r)
	if !validToken(tok) {
		return nil, "", ErrUnauthorized
	}
	q, err := o.Resolve(r)
	if err != nil {
		return nil, "", err
	}
	if !valid(q) {
		return nil, "", ErrInvalid
	}
	return q, tok, nil
}

// Shadow query preparation is observational; a resolver panic must not
// replace the independently computed local decision with a handler failure.
func shadowQuery(o GuardOptions, r *http.Request) (q *pb.CheckRequest, token string, err error) {
	defer func() {
		if recover() != nil {
			q, token, err = nil, "", ErrUnavailable
		}
	}()
	return query(o, r)
}
