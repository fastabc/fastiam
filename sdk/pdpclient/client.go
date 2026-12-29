// Package pdpclient provides a fail-closed mTLS client and 3-mode rollout Guard
// for the fastiam PDP. It imports zero server packages or database drivers.
package pdpclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	pb "github.com/fastabc/fastiam/api/gen/authzv1"
	"github.com/fastabc/fastkit/httpx"
	"github.com/fastabc/fastkit/jsonx"
	"github.com/fastabc/fastkit/netx"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	TransportHTTP         = "http"
	TransportGRPC         = "grpc"
	DefaultDecisionHeader = "X-FastIAM-Decision-ID"
	MaxTokenBytes         = 8192
	maxBytes              = 256 << 10
	MaxBatchItems         = 200
	MaxResourceAttributes = 32
)

var (
	ErrUnavailable  = errors.New("pdpclient: decision unavailable")
	ErrUnauthorized = errors.New("pdpclient: invalid or expired credential")
	ErrInvalid      = errors.New("pdpclient: invalid configuration or query")
)

type Options struct {
	Transport            string
	Endpoint             string
	Roots                *x509.CertPool
	Certificate          tls.Certificate
	GetClientCertificate func(*tls.CertificateRequestInfo) (*tls.Certificate, error)
	Timeout              time.Duration
}

type Client struct {
	base    string
	timeout time.Duration
	http    *http.Client
	conn    *grpc.ClientConn
	rpc     pb.AuthorizationServiceClient
}

func New(opts Options) (*Client, error) {
	hasStaticCert := len(opts.Certificate.Certificate) > 0 && opts.Certificate.PrivateKey != nil
	if opts.Roots == nil || (!hasStaticCert && opts.GetClientCertificate == nil) || opts.Timeout < 0 {
		return nil, ErrInvalid
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: opts.Roots.Clone()}
	if hasStaticCert {
		cfg.Certificates = []tls.Certificate{opts.Certificate}
	}
	if opts.GetClientCertificate != nil {
		cfg.GetClientCertificate = opts.GetClientCertificate
	}
	c := &Client{timeout: opts.Timeout}
	if c.timeout == 0 {
		c.timeout = 2 * time.Second
	}
	switch opts.Transport {
	case TransportGRPC:
		rawEndpoint := opts.Endpoint
		targetPrefix := "passthrough:///"
		if strings.HasPrefix(rawEndpoint, "dns:///") {
			targetPrefix = "dns:///"
			rawEndpoint = strings.TrimPrefix(rawEndpoint, "dns:///")
		}
		auth, err := netx.ParseAuthority(rawEndpoint, netx.AuthorityOptions{RequireCanonical: true})
		if err != nil || !auth.ExplicitPort || strings.ContainsAny(rawEndpoint, "/?#@") {
			return nil, ErrInvalid
		}
		cfg.ServerName = auth.Host
		c.conn, err = grpc.NewClient(targetPrefix+rawEndpoint,
			grpc.WithTransportCredentials(credentials.NewTLS(cfg)),
			grpc.WithDisableRetry(),
			grpc.WithDefaultCallOptions(grpc.MaxCallSendMsgSize(maxBytes), grpc.MaxCallRecvMsgSize(maxBytes)),
		)
		if err != nil {
			return nil, err
		}
		c.rpc = pb.NewAuthorizationServiceClient(c.conn)
	case TransportHTTP:
		u, err := url.Parse(opts.Endpoint)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return nil, ErrInvalid
		}
		c.base = strings.TrimRight(opts.Endpoint, "/") + "/api/v1/pdp/"
		dialer := &net.Dialer{Timeout: min(c.timeout, 5*time.Second), KeepAlive: 30 * time.Second}
		tr := &http.Transport{
			DialContext:            dialer.DialContext,
			TLSClientConfig:        cfg,
			TLSHandshakeTimeout:    min(c.timeout, 5*time.Second),
			ResponseHeaderTimeout:  c.timeout,
			ForceAttemptHTTP2:      true,
			IdleConnTimeout:        90 * time.Second,
			MaxResponseHeaderBytes: 16 << 10,
		}
		c.http = &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	default:
		return nil, ErrInvalid
	}
	return c, nil
}

func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	if c.conn != nil {
		return c.conn.Close()
	}
	if c.http != nil {
		c.http.CloseIdleConnections()
	}
	return nil
}

type httpCheckRequest struct {
	ScopeID            string            `json:"scope_id"`
	Permission         string            `json:"permission"`
	ResourceType       string            `json:"resource_type,omitempty"`
	ResourceID         string            `json:"resource_id,omitempty"`
	ResourceAttributes map[string]string `json:"resource_attributes,omitempty"`
	AtLeastRevision    int64             `json:"at_least_revision,omitempty"`
}

type httpBatchCheckRequest struct {
	Checks []httpCheckRequest `json:"checks"`
}

type httpCheckResponse struct {
	Decision          string `json:"decision"`
	DecisionID        string `json:"decision_id"`
	EvaluatedRevision *int64 `json:"evaluated_revision"`
}

type httpBatchCheckResponse struct {
	Results []httpCheckResponse `json:"results"`
}

func toHTTPCheckRequest(q *pb.CheckRequest) httpCheckRequest {
	return httpCheckRequest{
		ScopeID:            q.ScopeId,
		Permission:         q.Permission,
		ResourceType:       q.ResourceType,
		ResourceID:         q.ResourceId,
		ResourceAttributes: q.ResourceAttributes,
		AtLeastRevision:    q.AtLeastRevision,
	}
}

func fromHTTPCheckResponse(r httpCheckResponse) *pb.CheckResponse {
	// Zero is a valid initial revision, but a missing or null required JSON
	// field is not evidence that the authority evaluated revision zero.
	if r.EvaluatedRevision == nil {
		return nil
	}
	var dec pb.Decision
	switch r.Decision {
	case "DECISION_ALLOW":
		dec = pb.Decision_DECISION_ALLOW
	case "DECISION_DENY":
		dec = pb.Decision_DECISION_DENY
	default:
		dec = pb.Decision_DECISION_UNSPECIFIED
	}
	return &pb.CheckResponse{
		Decision:          dec,
		DecisionId:        r.DecisionID,
		EvaluatedRevision: *r.EvaluatedRevision,
	}
}

func (c *Client) postJSON(ctx context.Context, route, token string, input, output any) error {
	data, err := json.Marshal(input)
	if err != nil || len(data) > maxBytes {
		return ErrInvalid
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+route, bytes.NewReader(data))
	if err != nil {
		return ErrInvalid
	}
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(r)
	if err != nil {
		return ErrUnavailable
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return ErrUnauthorized
	case http.StatusBadRequest:
		return ErrInvalid
	case http.StatusOK:
	default:
		return ErrUnavailable
	}
	typ, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || typ != "application/json" {
		return ErrUnavailable
	}
	// Reject ambiguous or malformed authority responses without giving up
	// compatibility with future, unrecognized fields.
	if err := jsonx.DecodeOne(resp.Body, maxBytes, output, jsonx.Options{RequireObject: true, DuplicateKeys: jsonx.StructFold}); err != nil {
		return ErrUnavailable
	}
	return nil
}

func validToken(token string) bool {
	if len(token) == 0 || len(token) > MaxTokenBytes {
		return false
	}
	extracted := httpx.ExtractBearerHeader("Bearer " + token)
	return extracted != "" && extracted == token
}

func valid(q *pb.CheckRequest) bool {
	if q == nil || q.ScopeId == "" || q.Permission == "" ||
		q.AtLeastRevision < 0 || len(q.ResourceAttributes) > MaxResourceAttributes || proto.Size(q) > maxBytes {
		return false
	}
	if (q.ResourceType == "") != (q.ResourceId == "") {
		return false
	}
	if q.ResourceType == "" && len(q.ResourceAttributes) > 0 {
		return false
	}
	return true
}

func verified(r *pb.CheckResponse, floor int64) bool {
	return r != nil &&
		(r.Decision == pb.Decision_DECISION_ALLOW || r.Decision == pb.Decision_DECISION_DENY) &&
		r.EvaluatedRevision >= floor &&
		r.DecisionId != "" && len(r.DecisionId) <= 128 && !strings.ContainsAny(r.DecisionId, "\r\n")
}

func normalize(err error) error {
	if err == nil || errors.Is(err, ErrInvalid) || errors.Is(err, ErrUnauthorized) {
		return err
	}
	switch status.Code(err) {
	case codes.Unauthenticated:
		return ErrUnauthorized
	case codes.InvalidArgument:
		return ErrInvalid
	default:
		return ErrUnavailable
	}
}

func (c *Client) Check(ctx context.Context, token string, q *pb.CheckRequest) (*pb.CheckResponse, error) {
	if c == nil {
		return nil, ErrUnavailable
	}
	if !validToken(token) {
		return nil, ErrUnauthorized
	}
	if !valid(q) {
		return nil, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	var out *pb.CheckResponse
	var err error
	switch {
	case c.rpc != nil:
		out, err = c.rpc.Check(metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+token)), q)
	case c.http != nil:
		var raw httpCheckResponse
		err = c.postJSON(ctx, "check", token, toHTTPCheckRequest(q), &raw)
		if err == nil {
			out = fromHTTPCheckResponse(raw)
		}
	default:
		return nil, ErrUnavailable
	}
	if err != nil {
		return nil, normalize(err)
	}
	if ctx.Err() != nil || !verified(out, q.AtLeastRevision) {
		return nil, ErrUnavailable
	}
	return out, nil
}

func (c *Client) BatchCheck(ctx context.Context, token string, qs []*pb.CheckRequest) ([]*pb.CheckResponse, error) {
	if c == nil {
		return nil, ErrUnavailable
	}
	if len(qs) == 0 || len(qs) > MaxBatchItems {
		return nil, ErrInvalid
	}
	if !validToken(token) {
		return nil, ErrUnauthorized
	}
	for _, q := range qs {
		if !valid(q) {
			return nil, ErrInvalid
		}
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	in := &pb.BatchCheckRequest{Checks: qs}
	if proto.Size(in) > maxBytes {
		return nil, ErrInvalid
	}
	var out *pb.BatchCheckResponse
	var err error
	switch {
	case c.rpc != nil:
		out, err = c.rpc.BatchCheck(metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+token)), in)
	case c.http != nil:
		reqDTO := httpBatchCheckRequest{Checks: make([]httpCheckRequest, len(qs))}
		for i, q := range qs {
			reqDTO.Checks[i] = toHTTPCheckRequest(q)
		}
		var raw httpBatchCheckResponse
		err = c.postJSON(ctx, "batch-check", token, reqDTO, &raw)
		if err == nil {
			out = &pb.BatchCheckResponse{Results: make([]*pb.CheckResponse, len(raw.Results))}
			for i, item := range raw.Results {
				out.Results[i] = fromHTTPCheckResponse(item)
			}
		}
	default:
		return nil, ErrUnavailable
	}
	if err != nil {
		return nil, normalize(err)
	}
	if ctx.Err() != nil || out == nil || len(out.Results) != len(qs) {
		return nil, ErrUnavailable
	}
	for i, d := range out.Results {
		if !verified(d, qs[i].AtLeastRevision) || d.EvaluatedRevision != out.Results[0].EvaluatedRevision {
			return nil, ErrUnavailable
		}
	}
	return out.Results, nil
}
