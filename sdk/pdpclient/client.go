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
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	pb "github.com/fastabc/fastiam/sdk/pdpclient/authzv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const (
	TransportHTTP         = "http"
	TransportGRPC         = "grpc"
	DefaultDecisionHeader = "X-FastIAM-Decision-ID"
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
	Transport   string
	Endpoint    string
	Roots       *x509.CertPool
	Certificate tls.Certificate
	Timeout     time.Duration
}

type Client struct {
	base    string
	timeout time.Duration
	http    *http.Client
	conn    *grpc.ClientConn
	rpc     pb.AuthorizationServiceClient
}

func New(opts Options) (*Client, error) {
	if opts.Roots == nil || len(opts.Certificate.Certificate) == 0 || opts.Certificate.PrivateKey == nil || opts.Timeout < 0 {
		return nil, ErrInvalid
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: opts.Roots.Clone(), Certificates: []tls.Certificate{opts.Certificate}}
	c := &Client{timeout: opts.Timeout}
	if c.timeout == 0 {
		c.timeout = 2 * time.Second
	}
	switch opts.Transport {
	case TransportGRPC:
		host, port, err := net.SplitHostPort(opts.Endpoint)
		if err != nil || host == "" || port == "" || strings.ContainsAny(opts.Endpoint, "/?#@") {
			return nil, ErrInvalid
		}
		cfg.ServerName = host
		c.conn, err = grpc.NewClient("passthrough:///"+opts.Endpoint,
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
		tr := &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true, IdleConnTimeout: 90 * time.Second, MaxResponseHeaderBytes: 16 << 10}
		c.http = &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	default:
		return nil, ErrInvalid
	}
	return c, nil
}

func (c *Client) Close() error {
	if c.conn != nil {
		return c.conn.Close()
	}
	if c.http != nil {
		c.http.CloseIdleConnections()
	}
	return nil
}

func (c *Client) post(ctx context.Context, route, token string, input, output proto.Message) error {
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
	typ, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if typ != "application/json" {
		return ErrUnavailable
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil || len(data) > maxBytes || protojson.Unmarshal(data, output) != nil {
		return ErrUnavailable
	}
	return nil
}

func valid(token string, q *pb.CheckRequest) bool {
	if len(token) == 0 || len(token) > 8192 || q == nil || q.ScopeId == "" || q.Permission == "" ||
		q.AtLeastRevision < 0 || len(q.ResourceAttributes) > MaxResourceAttributes || proto.Size(q) > maxBytes {
		return false
	}
	if (q.ResourceType == "") != (q.ResourceId == "") {
		return false
	}
	for _, ch := range token {
		if ch <= 32 || ch > 126 || ch == ',' {
			return false
		}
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
	if !valid(token, q) {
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
		out = new(pb.CheckResponse)
		err = c.post(ctx, "check", token, q, out)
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
	if len(qs) == 0 || len(qs) > MaxBatchItems {
		return nil, ErrInvalid
	}
	for _, q := range qs {
		if !valid(token, q) {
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
		out = new(pb.BatchCheckResponse)
		err = c.post(ctx, "batch-check", token, in, out)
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
