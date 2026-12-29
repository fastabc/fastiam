// Package grpcpdp exposes fastiam's opt-in TLS 1.3 mTLS authorization service.
// New does not listen. Serve requires a previously bound loopback or private TCP listener.
package grpcpdp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	pb "github.com/fastabc/fastiam/api/gen/authzv1"
	"github.com/fastabc/fastiam/pdp/decision"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// Server wraps a gRPC authorization server configured with mandatory TLS 1.3 mTLS.
type Server struct{ server *grpc.Server }

type options struct {
	trustedDomains     []string
	getCertificate     func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	getConfigForClient func(*tls.ClientHelloInfo) (*tls.Config, error)
	maxConnectionAge   time.Duration
	invalid            bool
}

// Option configures Server construction.
type Option func(*options)

// WithGetCertificate supplies a dynamic server certificate loader for zero-downtime SVID rotation.
func WithGetCertificate(fn func(*tls.ClientHelloInfo) (*tls.Certificate, error)) Option {
	return func(o *options) {
		if fn == nil {
			o.invalid = true
			return
		}
		o.getCertificate = fn
	}
}

// WithGetConfigForClient supplies a dynamic per-handshake TLS config loader for SVID/CA rotation.
// A config without ClientCAs inherits the explicit client CA pool supplied to New.
// With no static CA pool, the loader must supply a non-nil ClientCAs on every handshake.
func WithGetConfigForClient(fn func(*tls.ClientHelloInfo) (*tls.Config, error)) Option {
	return func(o *options) {
		if fn == nil {
			o.invalid = true
			return
		}
		o.getConfigForClient = fn
	}
}

// WithMaxConnectionAge bounds long-lived mTLS connection lifetime so rotated SVIDs are picked up cleanly.
func WithMaxConnectionAge(d time.Duration) Option {
	return func(o *options) {
		if d <= 0 {
			o.invalid = true
			return
		}
		o.maxConnectionAge = d
	}
}

// WithTrustedDomains restricts accepted SPIFFE workload trust domains.
// Omit the option to rely on CA and workload registration checks alone;
// an explicitly provided allowlist must be nonempty and valid.
func WithTrustedDomains(domains ...string) Option {
	domains = slices.Clone(domains)
	return func(o *options) {
		if len(domains) == 0 {
			o.invalid = true
		}
		for _, d := range domains {
			clean := strings.ToLower(strings.TrimSpace(d))
			if strings.ContainsAny(clean, "/:?#@") || !decision.ValidWorkloadURI("spiffe://"+clean+"/workload") {
				o.invalid = true
				continue
			}
			if !slices.Contains(o.trustedDomains, clean) {
				o.trustedDomains = append(o.trustedDomains, clean)
			}
		}
	}
}

type adapter struct {
	pb.UnimplementedAuthorizationServiceServer
	service        decision.Decider
	trustedDomains []string
}

// New constructs a Server bound to svc using TLS 1.3 mutual authentication.
func New(svc decision.Decider, cert tls.Certificate, clients *x509.CertPool, opts ...Option) (*Server, error) {
	if svc == nil {
		return nil, decision.ErrInvalid
	}
	var o options
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	hasStaticCert := len(cert.Certificate) > 0 && cert.PrivateKey != nil
	if o.invalid || (clients == nil && o.getConfigForClient == nil) || (!hasStaticCert && o.getCertificate == nil && o.getConfigForClient == nil) {
		return nil, decision.ErrInvalid
	}
	cfg := &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		MinVersion: tls.VersionTLS13,
	}
	if hasStaticCert {
		cfg.Certificates = []tls.Certificate{cert}
	}
	if clients != nil {
		cfg.ClientCAs = clients.Clone()
	}
	if o.getCertificate != nil {
		cfg.GetCertificate = o.getCertificate
	}
	if o.getConfigForClient != nil {
		cfg.GetConfigForClient = rotatingTLSConfig(o.getConfigForClient, cfg.ClientCAs)
	}
	maxAge := o.maxConnectionAge
	if maxAge == 0 {
		maxAge = 30 * time.Minute
	}
	server := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(cfg)),
		grpc.ConnectionTimeout(5*time.Second),
		grpc.MaxRecvMsgSize(decision.MaxMessageBytes),
		grpc.MaxSendMsgSize(decision.MaxMessageBytes),
		grpc.MaxHeaderListSize(16<<10),
		grpc.MaxConcurrentStreams(128),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             15 * time.Second,
			PermitWithoutStream: false,
		}),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			MaxConnectionIdle:     5 * time.Minute,
			MaxConnectionAge:      maxAge,
			MaxConnectionAgeGrace: 15 * time.Second,
			Time:                  1 * time.Minute,
			Timeout:               20 * time.Second,
		}),
	)
	ad := &adapter{service: svc, trustedDomains: o.trustedDomains}
	pb.RegisterAuthorizationServiceServer(server, ad)
	return &Server{server: server}, nil
}

// Keep trust local to the workload PKI even during partial certificate rotations.
// A nil TLS ClientCAs pool has a different meaning: verification uses system roots.
func rotatingTLSConfig(load func(*tls.ClientHelloInfo) (*tls.Config, error), roots *x509.CertPool) func(*tls.ClientHelloInfo) (*tls.Config, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		next, err := load(hello)
		if err != nil {
			return nil, err
		}
		if next == nil {
			if roots == nil {
				return nil, decision.ErrInvalid
			}
			return nil, nil // tls uses the explicitly configured base config.
		}
		cp := next.Clone()
		if cp.ClientCAs == nil {
			if roots == nil {
				return nil, decision.ErrInvalid
			}
			cp.ClientCAs = roots
		}
		cp.ClientAuth = tls.RequireAndVerifyClientCert
		cp.MinVersion = tls.VersionTLS13
		return cp, nil
	}
}

// Serve accepts connections from a pre-bound loopback, RFC1918/ULA private, or RFC 6598 CGNAT TCP listener.
func (s *Server) Serve(l *net.TCPListener) error {
	if s == nil || s.server == nil || l == nil {
		return decision.ErrInvalid
	}
	addr, ok := l.Addr().(*net.TCPAddr)
	if !ok {
		return decision.ErrInvalid
	}
	ip, ipOK := netip.AddrFromSlice(addr.IP)
	if !ipOK {
		return decision.ErrInvalid
	}
	ip = ip.Unmap()
	if !ip.IsLoopback() && !ip.IsPrivate() && !cgnatPrefix.Contains(ip) {
		return decision.ErrInvalid
	}
	return s.server.Serve(l)
}

func (s *Server) GracefulStop() {
	if s != nil && s.server != nil {
		s.server.GracefulStop()
	}
}
func (s *Server) Stop() {
	if s != nil && s.server != nil {
		s.server.Stop()
	}
}

func rpcError(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, "canceled")
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, "deadline exceeded")
	case errors.Is(err, decision.ErrInvalid):
		return status.Error(codes.InvalidArgument, "invalid check")
	case errors.Is(err, decision.ErrUnauthorized):
		return status.Error(codes.Unauthenticated, "invalid credentials")
	case errors.Is(err, decision.ErrForbidden):
		return status.Error(codes.PermissionDenied, "caller not authorized")
	default:
		return status.Error(codes.Unavailable, "decision unavailable")
	}
}

func (a *adapter) Check(ctx context.Context, q *pb.CheckRequest) (*pb.CheckResponse, error) {
	result, err := a.BatchCheck(ctx, &pb.BatchCheckRequest{Checks: []*pb.CheckRequest{q}})
	if err != nil {
		return nil, err
	}
	return result.Results[0], nil
}

func (a *adapter) BatchCheck(ctx context.Context, b *pb.BatchCheckRequest) (*pb.BatchCheckResponse, error) {
	remote, ok := peer.FromContext(ctx)
	if !ok {
		return nil, rpcError(decision.ErrUnauthorized)
	}
	info, ok := remote.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return nil, rpcError(decision.ErrUnauthorized)
	}
	uri, err := decision.VerifiedURI(&info.State)
	if err != nil {
		return nil, rpcError(err)
	}
	if len(a.trustedDomains) > 0 {
		rest := strings.TrimPrefix(uri, "spiffe://")
		domainPart, _, _ := strings.Cut(rest, "/")
		if !slices.Contains(a.trustedDomains, strings.ToLower(domainPart)) {
			return nil, rpcError(decision.ErrForbidden)
		}
	}
	token, err := decision.Bearer(metadata.ValueFromIncomingContext(ctx, "authorization"))
	if err != nil {
		return nil, rpcError(err)
	}
	if b == nil || len(b.Checks) == 0 || len(b.Checks) > decision.MaxBatchItems {
		return nil, rpcError(decision.ErrInvalid)
	}
	checks := make([]decision.CheckInput, len(b.Checks))
	var floor int64
	for i, q := range b.Checks {
		if q == nil {
			return nil, rpcError(decision.ErrInvalid)
		}
		checks[i] = decision.CheckInput{
			ScopeID:            q.ScopeId,
			Permission:         q.Permission,
			ResourceType:       q.ResourceType,
			ResourceID:         q.ResourceId,
			ResourceAttributes: q.ResourceAttributes,
			AtLeastRevision:    q.AtLeastRevision,
		}
		if !checks[i].Valid() {
			return nil, rpcError(decision.ErrInvalid)
		}
		floor = max(floor, q.AtLeastRevision)
	}
	if err := ctx.Err(); err != nil {
		return nil, rpcError(err)
	}
	out, err := a.service.BatchCheck(ctx, uri, token, checks)
	if cause := ctx.Err(); cause != nil {
		return nil, rpcError(cause)
	}
	if err != nil {
		return nil, rpcError(err)
	}
	if len(out) != len(checks) {
		return nil, rpcError(decision.ErrUnavailable)
	}
	results := make([]*pb.CheckResponse, len(out))
	for i, d := range out {
		// A host may inject an alternative Decider. The transport must still
		// uphold the wire contract instead of relaying incomplete results.
		if d.EvaluatedRevision < floor || d.EvaluatedRevision != out[0].EvaluatedRevision ||
			d.DecisionID == "" || len(d.DecisionID) > 128 || strings.ContainsAny(d.DecisionID, "\r\n") {
			return nil, rpcError(decision.ErrUnavailable)
		}
		var verdict pb.Decision
		switch d.Decision {
		case decision.Allow:
			verdict = pb.Decision_DECISION_ALLOW
		case decision.Deny:
			verdict = pb.Decision_DECISION_DENY
		default:
			return nil, rpcError(decision.ErrUnavailable)
		}
		results[i] = &pb.CheckResponse{
			Decision:          verdict,
			DecisionId:        d.DecisionID,
			EvaluatedRevision: d.EvaluatedRevision,
		}
	}
	return &pb.BatchCheckResponse{Results: results}, nil
}
