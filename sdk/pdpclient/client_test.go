package pdpclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	pb "github.com/fastabc/fastiam/api/gen/authzv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

type testPKI struct {
	roots      *x509.CertPool
	serverCert tls.Certificate
	clientCert tls.Certificate
}

func makeTestPKI(t *testing.T) testPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	signLeaf := func(serial int64, cn string, ips []net.IP, dns []string, uri string, usage x509.ExtKeyUsage) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			IPAddresses:  ips,
			DNSNames:     dns,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		}
		if uri != "" {
			u, err := url.Parse(uri)
			if err != nil {
				t.Fatal(err)
			}
			tmpl.URIs = []*url.URL{u}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	}

	return testPKI{
		roots:      roots,
		serverCert: signLeaf(2, "127.0.0.1", []net.IP{net.ParseIP("127.0.0.1")}, []string{"localhost"}, "", x509.ExtKeyUsageServerAuth),
		clientCert: signLeaf(3, "workload", nil, nil, "spiffe://example.test/ns/gw/sa/edge", x509.ExtKeyUsageClientAuth),
	}
}

func TestClientValidationAndNilSafety(t *testing.T) {
	pki := makeTestPKI(t)

	// Nil receiver must not panic.
	var nilClient *Client
	if err := nilClient.Close(); err != nil {
		t.Fatalf("nil Close err = %v", err)
	}
	if _, err := nilClient.Check(context.Background(), "tok", &pb.CheckRequest{ScopeId: "root", Permission: "a:b.c"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil Check err = %v, want ErrUnavailable", err)
	}
	if _, err := nilClient.BatchCheck(context.Background(), "tok", []*pb.CheckRequest{{ScopeId: "root", Permission: "a:b.c"}}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil BatchCheck err = %v, want ErrUnavailable", err)
	}

	badOpts := []Options{
		{Transport: TransportHTTP, Endpoint: "https://127.0.0.1:443", Certificate: pki.clientCert}, // nil roots
		{Transport: TransportHTTP, Endpoint: "https://127.0.0.1:443", Roots: pki.roots},            // missing cert
		{Transport: TransportHTTP, Endpoint: "https://127.0.0.1:443", Roots: pki.roots, Certificate: pki.clientCert, Timeout: -time.Second},
		{Transport: "unknown", Endpoint: "https://127.0.0.1:443", Roots: pki.roots, Certificate: pki.clientCert},
		{Transport: TransportHTTP, Endpoint: "http://127.0.0.1:8080", Roots: pki.roots, Certificate: pki.clientCert},
		{Transport: TransportHTTP, Endpoint: "https://user@127.0.0.1:443", Roots: pki.roots, Certificate: pki.clientCert},
		{Transport: TransportHTTP, Endpoint: "https://127.0.0.1:443?x=1", Roots: pki.roots, Certificate: pki.clientCert},
		{Transport: TransportGRPC, Endpoint: "127.0.0.1:0", Roots: pki.roots, Certificate: pki.clientCert},
		{Transport: TransportGRPC, Endpoint: "127.0.0.1:70000", Roots: pki.roots, Certificate: pki.clientCert},
		{Transport: TransportGRPC, Endpoint: "127.0.0.1:0443", Roots: pki.roots, Certificate: pki.clientCert},
		{Transport: TransportGRPC, Endpoint: "127.0.0.1", Roots: pki.roots, Certificate: pki.clientCert},
		{Transport: TransportGRPC, Endpoint: "127.0.0.1:443/extra", Roots: pki.roots, Certificate: pki.clientCert},
	}
	for i, opts := range badOpts {
		if _, err := New(opts); !errors.Is(err, ErrInvalid) {
			t.Fatalf("case %d: New(%+v) = %v, want ErrInvalid", i, opts.Endpoint, err)
		}
	}

	// dns:/// target accepted for load-balanced gRPC endpoints.
	cDNS, err := New(Options{Transport: TransportGRPC, Endpoint: "dns:///127.0.0.1:9443", Roots: pki.roots, Certificate: pki.clientCert})
	if err != nil {
		t.Fatalf("dns:/// endpoint rejected: %v", err)
	}
	_ = cDNS.Close()
}

func TestHTTPClientCheckBatchCheckAndForwardCompat(t *testing.T) {
	pki := makeTestPKI(t)
	var mode string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok_ok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch mode {
		case "bad_request":
			w.WriteHeader(http.StatusBadRequest)
			return
		case "unavailable":
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		case "bad_ct":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("ok"))
			return
		case "lag":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"decision":"DECISION_ALLOW","decision_id":"d1","evaluated_revision":2}`))
			return
		case "mixed_rev":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"results":[{"decision":"DECISION_ALLOW","decision_id":"d1","evaluated_revision":5},{"decision":"DECISION_DENY","decision_id":"d2","evaluated_revision":6}]}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/pdp/check" {
			// Include an unknown future field to verify forward compatibility.
			_, _ = w.Write([]byte(`{"decision":"DECISION_ALLOW","decision_id":"dec_http_1","evaluated_revision":10,"future_field":"ignored"}`))
			return
		}
		if r.URL.Path == "/api/v1/pdp/batch-check" {
			var req httpBatchCheckRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"results":[{"decision":"DECISION_ALLOW","decision_id":"dec_b1","evaluated_revision":10},{"decision":"DECISION_DENY","decision_id":"dec_b2","evaluated_revision":10}]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.roots,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	srv.StartTLS()
	defer srv.Close()

	c, err := New(Options{
		Transport:   TransportHTTP,
		Endpoint:    srv.URL,
		Roots:       pki.roots,
		Certificate: pki.clientCert,
		Timeout:     2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx := context.Background()
	q := &pb.CheckRequest{ScopeId: "root", Permission: "app:doc.read", AtLeastRevision: 5}

	// Happy path + forward-compatible unknown JSON field.
	out, err := c.Check(ctx, "tok_ok", q)
	if err != nil || out.Decision != pb.Decision_DECISION_ALLOW || out.DecisionId != "dec_http_1" || out.EvaluatedRevision != 10 {
		t.Fatalf("HTTP Check failed: %+v err=%v", out, err)
	}

	// BatchCheck happy path.
	outs, err := c.BatchCheck(ctx, "tok_ok", []*pb.CheckRequest{q, {ScopeId: "root", Permission: "app:doc.write", AtLeastRevision: 5}})
	if err != nil || len(outs) != 2 || outs[0].Decision != pb.Decision_DECISION_ALLOW || outs[1].Decision != pb.Decision_DECISION_DENY {
		t.Fatalf("HTTP BatchCheck failed: %+v err=%v", outs, err)
	}

	// Auth / validation / fail-closed error mappings.
	if _, err := c.Check(ctx, "tok_bad", q); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("401 expected ErrUnauthorized, got %v", err)
	}
	if _, err := c.Check(ctx, "tok_ok", &pb.CheckRequest{ScopeId: "root", Permission: "a:b", ResourceType: "doc"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("half resource pair expected ErrInvalid, got %v", err)
	}
	if _, err := c.BatchCheck(ctx, "tok_ok", nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty batch expected ErrInvalid, got %v", err)
	}

	mode = "bad_request"
	if _, err := c.Check(ctx, "tok_ok", q); !errors.Is(err, ErrInvalid) {
		t.Fatalf("400 expected ErrInvalid, got %v", err)
	}
	mode = "unavailable"
	if _, err := c.Check(ctx, "tok_ok", q); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("503 expected ErrUnavailable, got %v", err)
	}
	mode = "bad_ct"
	if _, err := c.Check(ctx, "tok_ok", q); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("non-JSON expected ErrUnavailable, got %v", err)
	}
	mode = "lag"
	if _, err := c.Check(ctx, "tok_ok", q); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("revision lag expected ErrUnavailable, got %v", err)
	}
	mode = "mixed_rev"
	if _, err := c.BatchCheck(ctx, "tok_ok", []*pb.CheckRequest{q, q}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("mixed batch revision expected ErrUnavailable, got %v", err)
	}
}

type fakeGRPCAuthzServer struct {
	pb.UnimplementedAuthorizationServiceServer
	checkFn func(context.Context, *pb.CheckRequest) (*pb.CheckResponse, error)
	batchFn func(context.Context, *pb.BatchCheckRequest) (*pb.BatchCheckResponse, error)
}

func (f fakeGRPCAuthzServer) Check(ctx context.Context, req *pb.CheckRequest) (*pb.CheckResponse, error) {
	return f.checkFn(ctx, req)
}

func (f fakeGRPCAuthzServer) BatchCheck(ctx context.Context, req *pb.BatchCheckRequest) (*pb.BatchCheckResponse, error) {
	return f.batchFn(ctx, req)
}

func TestGRPCClientCheckAndBatchCheck(t *testing.T) {
	pki := makeTestPKI(t)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lis.Close()

	var grpcErr error
	var rev int64 = 12
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.roots,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})))
	pb.RegisterAuthorizationServiceServer(srv, fakeGRPCAuthzServer{
		checkFn: func(_ context.Context, _ *pb.CheckRequest) (*pb.CheckResponse, error) {
			if grpcErr != nil {
				return nil, grpcErr
			}
			return &pb.CheckResponse{Decision: pb.Decision_DECISION_ALLOW, DecisionId: "dec_grpc_1", EvaluatedRevision: rev}, nil
		},
		batchFn: func(_ context.Context, req *pb.BatchCheckRequest) (*pb.BatchCheckResponse, error) {
			if grpcErr != nil {
				return nil, grpcErr
			}
			res := make([]*pb.CheckResponse, len(req.Checks))
			for i := range req.Checks {
				res[i] = &pb.CheckResponse{Decision: pb.Decision_DECISION_ALLOW, DecisionId: "dec_gb", EvaluatedRevision: rev}
			}
			return &pb.BatchCheckResponse{Results: res}, nil
		},
	})
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	c, err := New(Options{
		Transport:   TransportGRPC,
		Endpoint:    lis.Addr().String(),
		Roots:       pki.roots,
		Certificate: pki.clientCert,
		Timeout:     2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx := context.Background()
	q := &pb.CheckRequest{ScopeId: "root", Permission: "app:doc.read", AtLeastRevision: 10}
	out, err := c.Check(ctx, "tok_grpc", q)
	if err != nil || out.Decision != pb.Decision_DECISION_ALLOW || out.DecisionId != "dec_grpc_1" {
		t.Fatalf("gRPC Check failed: %+v err=%v", out, err)
	}
	outs, err := c.BatchCheck(ctx, "tok_grpc", []*pb.CheckRequest{q, q})
	if err != nil || len(outs) != 2 {
		t.Fatalf("gRPC BatchCheck failed: %+v err=%v", outs, err)
	}

	grpcErr = status.Error(codes.Unauthenticated, "bad token")
	if _, err := c.Check(ctx, "tok_grpc", q); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("Unauthenticated expected ErrUnauthorized, got %v", err)
	}
	grpcErr = status.Error(codes.InvalidArgument, "bad arg")
	if _, err := c.Check(ctx, "tok_grpc", q); !errors.Is(err, ErrInvalid) {
		t.Fatalf("InvalidArgument expected ErrInvalid, got %v", err)
	}
	grpcErr = status.Error(codes.Internal, "boom")
	if _, err := c.Check(ctx, "tok_grpc", q); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Internal expected ErrUnavailable, got %v", err)
	}

	grpcErr = nil
	rev = 4
	if _, err := c.Check(ctx, "tok_grpc", q); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("stale gRPC revision expected ErrUnavailable, got %v", err)
	}
}

func TestHTTPResponseRequiresExplicitRevision(t *testing.T) {
	for _, tc := range []struct {
		name   string
		suffix string
		want   bool
	}{
		{"zero", `,"evaluated_revision":0`, true},
		{"absent", "", false},
		{"null", `,"evaluated_revision":null`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var raw httpCheckResponse
			if err := json.Unmarshal([]byte(`{"decision":"DECISION_DENY","decision_id":"d1"`+tc.suffix+"}"), &raw); err != nil {
				t.Fatal(err)
			}
			if got := verified(fromHTTPCheckResponse(raw), 0); got != tc.want {
				t.Fatalf("verified=%v want=%v", got, tc.want)
			}
		})
	}
}

func TestHTTPResponseContractRejectsAmbiguity(t *testing.T) {
	pki := makeTestPKI(t)
	const valid = `{"decision":"DECISION_DENY","decision_id":"d1","evaluated_revision":5,"future_field":true}`
	for _, tc := range []struct {
		name, body, contentType string
		batch, accept           bool
	}{
		{name: "forward field", body: valid, contentType: "application/json", accept: true},
		{name: "duplicate response field", body: `{"decision":"DECISION_DENY","decision_id":"d1","decision_id":"d1","evaluated_revision":5}`, contentType: "application/json"},
		{name: "ambiguous field spelling", body: `{"decision":"DECISION_DENY","decision_id":"d1","Decision_ID":"d1","evaluated_revision":5}`, contentType: "application/json"},
		{name: "nested duplicate", body: `{"results":[{"decision":"DECISION_DENY","decision_id":"d1","evaluated_revision":5,"evaluated_revision":5}]}`, contentType: "application/json", batch: true},
		{name: "malformed content type", body: valid, contentType: "application/json; broken"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				_, _ = w.Write([]byte(tc.body))
			}))
			srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pki.serverCert}, ClientCAs: pki.roots, ClientAuth: tls.RequireAndVerifyClientCert}
			srv.StartTLS()
			defer srv.Close()
			client, err := New(Options{Transport: TransportHTTP, Endpoint: srv.URL, Roots: pki.roots, Certificate: pki.clientCert})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			q := &pb.CheckRequest{ScopeId: "root", Permission: "app:doc.read", AtLeastRevision: 5}
			if tc.batch {
				_, err = client.BatchCheck(t.Context(), "test.token", []*pb.CheckRequest{q})
			} else {
				_, err = client.Check(t.Context(), "test.token", q)
			}
			if tc.accept && err != nil {
				t.Fatal(err)
			}
			if !tc.accept && !errors.Is(err, ErrUnavailable) {
				t.Fatalf("ambiguous response must be unavailable; got %v", err)
			}
		})
	}
}
