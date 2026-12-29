//go:build fastiam_cohort

package grpcpdp_test

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	pb "github.com/fastabc/fastiam/api/gen/authzv1"
	"github.com/fastabc/fastiam/domain/authz"
	domainid "github.com/fastabc/fastiam/domain/identity"
	"github.com/fastabc/fastiam/pdp"
	"github.com/fastabc/fastiam/pdp/decision"
	"github.com/fastabc/fastiam/pdp/grpcpdp"
	"github.com/fastabc/fastiam/policy"
	"github.com/fastabc/fastiam/store"
	"github.com/fastabc/fastiam/store/memory"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type staticTokenAuth struct {
	tokens map[string]domainid.Principal
}

func (a staticTokenAuth) AuthenticateAnyToken(_ context.Context, raw string) (domainid.Principal, error) {
	p, ok := a.tokens[raw]
	if !ok {
		return domainid.Principal{}, decision.ErrUnauthorized
	}
	return p, nil
}

func (a staticTokenAuth) AuthenticateAnyTokenOnStore(ctx context.Context, _ store.Store, raw string) (domainid.Principal, error) {
	return a.AuthenticateAnyToken(ctx, raw)
}

func TestGRPCStoreAuthorityOwnerIDAndOrphanAttributes(t *testing.T) {
	// This test is required in both source-candidate and published-pins CI.
	// It checks policy semantics across SDK boundaries, not just gRPC translation.
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	st := memory.New()
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC()
	if err := st.CreateRealm(ctx, domainid.Realm{ID: "r1", Name: "R1", Enabled: true, RootScopeID: authz.RootScopeID, Boundary: []string{"app:*"}, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAccount(ctx, domainid.Account{ID: "owner", RealmID: "r1", Kind: domainid.AccountKindHuman, Email: "owner@example.test", AdminState: domainid.AccountAdminEnabled, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateClient(ctx, domainid.Client{ID: "gw", RealmID: "r1", Name: "GW", Kind: domainid.ClientKindService, Enabled: true, WorkloadSPIFFEURI: callerURI, AllowedPermissions: []string{"app:*"}, Revision: 1, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.WithPolicyTx(ctx, func(tx store.Store) error {
		if err := tx.UpsertRole(ctx, authz.PolicyRole{
			ID: "r_no_self", RealmID: "r1", ScopeID: authz.RootScopeID, Name: "FourEyes",
			ConditionJSON: `{"field":"resource.owner_id","op":"neq","value_ref":"subject.id"}`,
			Rules:         map[string]authz.Effect{"app:doc.approve": authz.EffectAllow},
			CreatedAt:     now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		return tx.CreateBinding(ctx, authz.PolicyBinding{
			ID: "b1", RealmID: "r1", ScopeID: authz.RootScopeID,
			SubjectType: authz.SubjectTypeAccount, SubjectID: "owner", RoleID: "r_no_self", CreatedAt: now,
		})
	}); err != nil {
		t.Fatal(err)
	}
	eng := policy.NewEngine(st, nil)
	svc, err := pdp.NewStoreService(st, eng, staticTokenAuth{tokens: map[string]domainid.Principal{"tok-owner": {RealmID: "r1", AccountID: "owner"}}})
	if err != nil {
		t.Fatal(err)
	}
	serverCert, clientCert, _, _, _, roots := makeCertBundle(t)
	srv, err := grpcpdp.New(svc, serverCert, roots, grpcpdp.WithTrustedDomains("test.local"))
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(lis.(*net.TCPListener)) }()
	defer srv.Stop()
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{clientCert}, RootCAs: roots,
	})))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cl := pb.NewAuthorizationServiceClient(conn)
	mdCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer tok-owner"))
	resp, err := cl.Check(mdCtx, &pb.CheckRequest{
		ScopeId: authz.RootScopeID, Permission: "app:doc.approve",
		ResourceType: "doc", ResourceId: "d1", ResourceAttributes: map[string]string{"owner_id": "owner"},
	})
	if err != nil || resp.Decision != pb.Decision_DECISION_DENY {
		t.Fatalf("gRPC owner self-approve want DENY, got resp=%+v err=%v", resp, err)
	}
	peer, err := cl.Check(mdCtx, &pb.CheckRequest{
		ScopeId: authz.RootScopeID, Permission: "app:doc.approve",
		ResourceType: "doc", ResourceId: "d1", ResourceAttributes: map[string]string{"owner_id": "another-account"},
	})
	if err != nil || peer.GetDecision() != pb.Decision_DECISION_ALLOW {
		t.Fatalf("gRPC non-owner approval: got %v err=%v; want ALLOW", peer, err)
	}
	if _, err := cl.Check(mdCtx, &pb.CheckRequest{
		ScopeId: authz.RootScopeID, Permission: "app:doc.approve",
		ResourceAttributes: map[string]string{"owner_id": "owner"},
	}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("gRPC orphan resource_attributes want InvalidArgument, got %v", err)
	}
}
