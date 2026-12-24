# fastiam

English | [中文](./README.zh.md)

[![Go Reference](https://pkg.go.dev/badge/github.com/fastabc/fastiam.svg)](https://pkg.go.dev/github.com/fastabc/fastiam)
[![CI](https://github.com/fastabc/fastiam/actions/workflows/ci.yml/badge.svg)](https://github.com/fastabc/fastiam/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/fastabc/fastiam)](https://github.com/fastabc/fastiam/releases)

`fastiam` is a standalone, modular Go Identity & Access Management (IAM), RBAC+ABAC policy engine, and fail-closed Policy Decision Point (PDP) library.

The root module (`github.com/fastabc/fastiam`, Go `1.25.0+`) has **zero third-party dependencies**—it builds solely on the Go standard library and `github.com/fastabc/fastkit`. Heavy drivers and transports live in isolated optional submodules with their own `go.mod` files.

## Highlights

- **Dual-Mode Facades**: Use `NewSingleRealm` for single-tenant applications or `NewMultiRealm` for full multi-realm isolation with custom `ScopeSchema`, `ScopeAnchorGuard`, `RealmUpdateGuard`, and `SessionBindingResolver`.
- **Realm & Scope Isolation**: Isolated realms with retirement ID reservation, arbitrary-depth materialized-path Typed Scope Trees, soft-delete recycle bin, and transactional anchor guards.
- **6-Step RBAC + ABAC Policy Engine**: Compiled read-only snapshots keyed by monotonic `PolicyVersion` with coalesced singleflight rebuilds, inverted subject indexes, bounded AST conditions (`depth <= 16`, `nodes <= 128`, fail-closed on malformed rules), `ResourceConstraint` SPI, wildcard anti-escalation checks, `DryRun` impact analysis, and `EvalSession` batch evaluation.
- **Identity & Auth Primitives (`authkit/`)**:
  - `password`: `PBKDF2Hasher`, `CompositeHasher` (zero-reset multi-algorithm verification and optional login rehash), complexity `Policy`, and `DomainTokenPolicy` over `fastkit/cryptox.TokenRing`.
  - `totp`: RFC 6238 constant-time ±1 step verification with `matchedStep` replay protection (90s limiter window) and recovery codes.
  - `oauth2`: 52 built-in third-party OAuth2/OIDC presets aligned with `github.com/golang/oauth2` (ordered by global adoption, plus generic `oidc` / `custom`), inspectable configuration & parameter key catalog (`PresetCatalog` / `IdPService.OAuthProviderCatalog`), OIDC Discovery, JWKS verification (RSA/ECDSA/Ed25519), and PKCE S256 using `fastkit/netx/ssrf` outbound protection, `fastkit/errx` secret-safe error wrapping, and `fastkit/iox` + `fastkit/jsonx` bounded single-value decoding. See [docs/oauth-providers.md](./docs/oauth-providers.md).
  - `ldap`: Pure-stdlib LDAPv3 / Active Directory BER client with TLS and StartTLS.
  - `ipfilter`: Fail-closed CIDR/IP allowlist delegating interval matching to `fastkit/ruleset.IPSet`.
- **Security-First Session & Account Flows (`iam/`)**: HTTPS `__Host-` session cookies with no fallback to unprefixed names, `LockAccountForLogin` TOCTOU guard, single-use atomic Step-Up proofs (`GetAndDelete`), per-realm OIDC IdP with PKCE S256 and `client_credentials`, invitation CAS transitions, and `fastkit/cryptox.SecretBox` encryption at rest.
- **Fail-Closed PDP (`pdp/`)**: Transport-neutral `DecisionService` (`Check`, atomic `BatchCheck` 1..200, `AtLeastRevision`), single-snapshot `StoreTokenAuthenticator` (prevents single-connection SQLite deadlocks), and pure `net/http` mTLS handler (`/api/v1/pdp/{check,batch-check,forward}`) extracting SPIFFE URIs strictly from TLS 1.3 `VerifiedChains`.
- **Clean Storage Ports (`store/`)**: 12 cohesive IAM ports (`TxManager`, `RealmStore`, `ClientStore`, `IdPStore`, `DirectoryStore`, `CredentialStore`, `SessionStore`, `AuthTokenStore`, `InvitationStore`, `ScopeStore`, `PolicyStore`, `AuditStore`) with configurable `TableOptions{Prefix}` (default `"iam_"`), transactional `store/memory`, versioned `store/kv` (with `Watch` invalidation), and a shared `store/storetest` conformance suite.
- **Pure `net/http` Middleware & Handlers (`httpapi/`)**: `Authenticate`, `RequirePermission`, `RequireAny`, `CSRF` (`Sec-Fetch-Site` + strict `fastkit/httpx.ParseOrigin` / `fastkit/netx.ParseAuthority` or token), `StepUp`, and mountable identity endpoints (including authenticated OAuth account linking/unlinking with lockout protection).

## Module Layout

| Module | Import Path | Purpose |
| --- | --- | --- |
| Root | `github.com/fastabc/fastiam` | Zero-third-party-dep IAM core, `authkit`, `coord`, `store/{memory,kv,storetest}`, `scope`, `policy`, `iam`, `audit`, `pdp`, `httpapi` |
| Argon2id | `github.com/fastabc/fastiam/hasher/argon2` | PHC `$argon2id$v=19$...` password hasher implementing `password.Hasher` |
| GORM Store | `github.com/fastabc/fastiam/store/gorm` | 18-table SQL backend with dynamic `TableOptions{Prefix}` and dialect migrations |
| Redis Coord | `github.com/fastabc/fastiam/coord/redis` | Distributed `EphemeralStore`, Lua-atomic `Limiter`, and `RevisionBroadcaster` |
| PDP Client | `github.com/fastabc/fastiam/sdk/pdpclient` | Zero-server-dep HTTP/gRPC mTLS client + `Guard` (`ModeLocal` / `ModeShadow` / `ModeEnforce`) |
| gRPC PDP | `github.com/fastabc/fastiam/pdp/grpc` | TLS 1.3 mTLS SPIFFE gRPC server wrapping `pdp.DecisionService` |

## Quickstart

### Single-Realm Mode

```go
package main

import (
	"context"
	"crypto/rand"
	"log"

	"github.com/fastabc/fastiam"
	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/store/memory"
)

func main() {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		log.Fatal(err)
	}
	rt, err := fastiam.NewSingleRealm(memory.New(), fastiam.SingleRealmConfig{
		SigningSecret: secret,
		ScopeKinds:    []string{"tenant"},
		Hasher:        password.DefaultHasher(),
	})
	if err != nil {
		log.Fatal(err)
	}
	defer rt.Close()

	_ = context.Background()
}
```

### Multi-Realm Mode

```go
package main

import (
	"crypto/rand"
	"log"

	"github.com/fastabc/fastiam"
	"github.com/fastabc/fastiam/authkit/password"
	"github.com/fastabc/fastiam/store/memory"
)

func main() {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		log.Fatal(err)
	}
	rt, err := fastiam.NewMultiRealm(memory.New(), fastiam.MultiRealmConfig{
		SigningSecret: secret,
		Hasher:        password.DefaultHasher(),
		// Optionally inject ScopeSchema, AnchorGuard, RealmGuard,
		// SessionBinding, ClientGrants, ScopeFromContext, Tracer, and Coord.
	})
	if err != nil {
		log.Fatal(err)
	}
	defer rt.Close()
}
```

## KV storage and upgrades

Use a dedicated prefix for each store. This example imports `github.com/fastabc/fastiam/store/kv` as `kv`.

```go
st := kv.NewStore(kv.NewMemoryBackend(), kv.WithPrefix("app/iam"))
```

Custom `kv.Backend` implementations must now provide `CommitCAS(ctx context.Context, prefix string, expected map[string]int64, changes map[string][]byte) error`. `List` must return a consistent prefix snapshot. In one transaction, compare all full keys and versions, including additions and removals, then apply the complete batch including the policy revision. A nil value deletes a key. Reject writes outside the prefix. Return `domain.ErrConflict` for stale snapshots. On error publish no writes or events. The store never retries callbacks.

Stop old writers before upgrading. Record keys are unchanged. Protect KV data and `ExportRecords` as sensitive storage. Older records may lack credential hashes, login counters or encrypted provider settings. Restore missing data from a trusted backup or reset affected credentials, reissue tokens and reconfigure providers as needed. The upgrade cannot recover omitted fields.

`WatchRevisions` takes a policy revision, distinct from the backend event cursor. If a slow reader's stream closes, reconnect using the last received revision to catch up to the latest stored value.

## Security Invariants

- Account self-service under `/auth` requires a human session for logout, sessions, PATs, MFA and step-up. `GET /auth/me` also accepts supported bearer credentials. `AuthService.RevokeOwnCredential` restricts revocation to the caller's sessions and PATs. Missing, foreign and wrong-type targets all return HTTP 403.
- Use `WithPolicyTx` or `WithPolicyFence` for policy changes. `UpdateGroup` preserves members for nil `MemberIDs` and clears them for an empty slice. Bindings and grants are active from the start time until just before expiry. Snapshot errors discard authorization results.
- **Realm isolation**: Tokens are HMAC-domain-separated per realm and credential kind; PDP checks enforce `client.RealmID != "" && principal.RealmID == client.RealmID`.
- **Immediate revocation**: Account enabled/locked/expired state is never cached across requests; policy updates advance a monotonic `PolicyVersion` fence.
- **HTTPS cookie & CSRF hygiene**: HTTPS requests strictly require `__Host-` session cookies without falling back to unprefixed names; cookie-authenticated writes enforce same-origin or CSRF validation.
- **Replay & TOCTOU defense**: TOTP codes are deduplicated over the 90-second ±1 step window via atomic limiter keys; logins re-verify account state and credential hashes under `LockAccountForLogin`.
- **Fail-closed PDP**: Errors, timeouts, lagging revisions (`revision < AtLeastRevision`), invalid certificates, or forged headers never produce `ALLOW`.

## Development

```bash
make check-zero-deps
make check-no-reverse-deps
make test-all
```

## License

[MIT](./LICENSE)
