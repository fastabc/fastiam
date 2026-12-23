// Package grpcpdp exposes fastiam's opt-in TLS 1.3 mTLS authorization service.
// New does not listen. Serve requires a previously bound loopback or private TCP listener.
package grpcpdp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"time"

	"github.com/fastabc/fastiam/pdp/decision"
	pb "github.com/fastabc/fastiam/sdk/pdpclient/authzv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// Server wraps a gRPC authorization server configured with mandatory TLS 1.3 mTLS.
type Server struct{ server *grpc.Server }

type options struct {
	legacyFastDashService bool
}

// Option configures Server construction.
type Option func(*options)

// WithLegacyFastDashService registers an alias service descriptor under
// fastdash.authz.v1.AuthorizationService pointing at the same handler to ease migrations.
func WithLegacyFastDashService(enabled bool) Option {
	return func(o *options) {
		o.legacyFastDashService = enabled
	}
}

type adapter struct {
	pb.UnimplementedAuthorizationServiceServer
	service decision.Decider
}

// New constructs a Server bound to svc using TLS 1.3 mutual authentication.
func New(svc decision.Decider, cert tls.Certificate, clients *x509.CertPool, opts ...Option) (*Server, error) {
	if svc == nil || clients == nil || len(cert.Certificate) == 0 || cert.PrivateKey == nil {
		return nil, decision.ErrInvalid
	}
	var o options
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    clients.Clone(),
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	server := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(cfg)),
		grpc.ConnectionTimeout(5*time.Second),
		grpc.MaxRecvMsgSize(decision.MaxMessageBytes),
		grpc.MaxSendMsgSize(decision.MaxMessageBytes),
		grpc.MaxHeaderListSize(16<<10),
		grpc.MaxConcurrentStreams(128),
	)
	ad := &adapter{service: svc}
	pb.RegisterAuthorizationServiceServer(server, ad)
	if o.legacyFastDashService {
		legacyDesc := pb.AuthorizationService_ServiceDesc
		legacyDesc.ServiceName = "fastdash.authz.v1.AuthorizationService"
		server.RegisterService(&legacyDesc, ad)
	}
	return &Server{server: server}, nil
}

// Serve accepts connections from a pre-bound loopback or private TCP listener.
func (s *Server) Serve(l *net.TCPListener) error {
	if l == nil {
		return decision.ErrInvalid
	}
	addr, ok := l.Addr().(*net.TCPAddr)
	if !ok || (!addr.IP.IsLoopback() && !addr.IP.IsPrivate()) {
		return decision.ErrInvalid
	}
	return s.server.Serve(l)
}

func (s *Server) GracefulStop() { s.server.GracefulStop() }
func (s *Server) Stop()         { s.server.Stop() }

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
	token, err := decision.Bearer(metadata.ValueFromIncomingContext(ctx, "authorization"))
	if err != nil {
		return nil, rpcError(err)
	}
	if b == nil || len(b.Checks) == 0 || len(b.Checks) > decision.MaxBatchItems || len(b.ProtoReflect().GetUnknown()) != 0 {
		return nil, rpcError(decision.ErrInvalid)
	}
	checks := make([]decision.CheckInput, len(b.Checks))
	for i, q := range b.Checks {
		if q == nil || len(q.ProtoReflect().GetUnknown()) != 0 {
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
	}
	out, err := a.service.BatchCheck(ctx, uri, token, checks)
	if err != nil {
		return nil, rpcError(err)
	}
	if len(out) != len(checks) {
		return nil, rpcError(decision.ErrUnavailable)
	}
	results := make([]*pb.CheckResponse, len(out))
	for i, d := range out {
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
