# fastiam

English | [中文](./README.zh.md)

[![Go Reference](https://pkg.go.dev/badge/github.com/fastabc/fastiam.svg)](https://pkg.go.dev/github.com/fastabc/fastiam)
[![CI](https://github.com/fastabc/fastiam/actions/workflows/ci.yml/badge.svg)](https://github.com/fastabc/fastiam/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/fastabc/fastiam)](https://github.com/fastabc/fastiam/releases)

`fastiam` is a standalone, modular Go Identity & Access Management (IAM), RBAC+ABAC policy engine, and fail-closed Policy Decision Point (PDP) library.

The root module (`github.com/fastabc/fastiam`, Go `1.25.0+`) has **zero third-party dependencies**—it builds solely on the Go standard library and `github.com/fastabc/fastkit`. Heavy drivers and transports live in isolated optional submodules with their own `go.mod` files.

## Highlights

- **Dual-Mode Facades**: Use `NewSingleRealm` for single-tenant applications or `NewMultiRealm` for full multi-realm isolation with custom `ScopeSchema`, `ScopeAnchorGuard`, `RealmUpdateGuard`, `SessionBindingResolver`, `ClientGrantResolver`, `Tracer`, and `Coordinator`.
- **Pure Domain Contracts (`domain/`)**: Zero `net/http` dependency in `domain/...`; strongly typed enums (`SubjectType`, `Effect`, `CredentialType`, `ScopeKind`, `ClientKind`, `IdPKind`, `AdminState`) with host-agnostic `ClientCredentialsGrant` (`Audience` + `Attributes`).
- **Realm & Scope Isolation**: Isolated realms with retirement ID reservation, arbitrary-depth materialized-path Typed Scope Trees (700-byte path bound enforced on create and move), soft-delete recycle bin with `deletedEpoch` restore isolation, and transactional anchor guards.
- **6-Step RBAC + ABAC Policy Engine (`policy/`)**: Compiled read-only snapshots keyed by monotonic `PolicyVersion` with `fastkit/syncx.Singleflight` coalesced rebuilds, `coord.RevisionBroadcaster` cluster invalidation (`StartRevisionSync`), inverted subject indexes, bounded AST conditions (`depth <= 16`, `nodes <= 128`, `fastkit/ruleset.IPSet` CIDR evaluation, fail-closed on NaN/Inf/malformed rules), `ResourceConstraint` SPI, wildcard anti-escalation checks, `DryRun` impact analysis, `CheckDecisionsOnSnapshot` (zero-trace PDP fast path), and `EvalSession`.
- **Identity & Auth Primitives (`authkit/`)**:
  - `password`: `PBKDF2Hasher` (bounded `MaxPasswordBytes`, configurable hash vs verify iteration floors), `CompositeHasher` (zero-reset multi-algorithm verification and optional login rehash), and complexity `Policy`.
  - `totp`: RFC 6238 constant-time ±1 step verification with 128-bit minimum secret entropy, `matchedStep` replay protection (90s limiter window), and single-source recovery code generation/normalization.
  - `oauth2` & `oauth2/catalog`: 52 built-in third-party OAuth2/OIDC presets aligned with `github.com/golang/oauth2` (plus generic `oidc` / `custom`), pluggable `Driver` SPI (`WithDriver`), bilingual parameter catalog in `authkit/oauth2/catalog`, singleflight TTL-cached OIDC Discovery & JWKS verification (RSA/ECDSA/Ed25519 with strict `azp`/`crit`/`typ`/`nonce` checks), PKCE S256 via `fastkit/cryptox.RandomBase64URL`, and fail-closed `fastkit/netx/ssrf` outbound protection (`AllowLoopback: false` by default). See [docs/oauth-providers.md](./docs/oauth-providers.md).
  - `ldap`: Pure-stdlib LDAPv3 / Active Directory BER client with `fastkit/netx/ssrf` dialing, TLS/StartTLS buffered-byte injection protection, and 1 MiB progressive BER decoding.
  - `ipfilter`: Fail-closed CIDR/IP allowlist delegating interval matching to `fastkit/ruleset.IPSet`.
- **Security-First Session & Account Flows (`iam/`)**: Unified `iam/token_policy.go` (`iam_*` token prefixes), `[]byte` signing/encryption secrets, HTTPS `__Host-` session cookies with no fallback, `LockAccountForLogin` TOCTOU guard (with atomic login rehash and timing dummy hash), rate-limited single-use Step-Up proofs (`GetAndDelete`), per-realm OIDC IdP with atomic PKCE S256 code exchange and `client_credentials`, transactional audit recording for auth/realm/client/IdP mutations, and `fastkit/cryptox.SecretBox` encryption at rest.
- **Fail-Closed PDP (`pdp/`, `pdp/grpcpdp`, `api/gen/authzv1`, `sdk/pdpclient`)**: Transport-neutral `DecisionService` (`Check`, atomic `BatchCheck` 1..200, `AtLeastRevision`), `ObserveDecider` post-fence metrics/tracing, single-snapshot `StoreTokenAuthenticator`, pure `net/http` mTLS handler (`/api/v1/pdp/{check,batch-check,forward}`), and symmetrical wire decoupling where `pdp/grpcpdp` and `sdk/pdpclient` depend only on `api/gen/authzv1`.
- **Clean Storage & Coordinator Ports (`store/`, `coord/`)**: 12 cohesive IAM ports with enhanced `TableOptions` (`Prefix` auto trailing `_`, `NoPrefix`, PostgreSQL `Schema`), lock-free CoW `store/memory`, Watch-synced O(1) indexed `store/kv` with key-set CAS (`kv.Open` / `kv.ValidatePrefix`), driver-free `store/gorm` (PostgreSQL, MySQL, MariaDB, TiDB, SQLite), `coord/memory` & `coord/redis` (`UniversalClient` + Pub/Sub), plus shared `store/storetest` and `coord/coordtest` conformance suites.
- **Pure `net/http` Middleware & Handlers (`httpapi/`)**: `Authenticate` (503 on store error, 401 on credential rejection), `RequirePermission`, `RequireAny`, `CSRF` / `NewCSRF` (scheme-checked same-origin + `AllowedOrigins` + double-submit token), `StepUp`, and mountable `/auth/*` identity endpoints.

## Module Layout

| Module | Import Path | Purpose |
| --- | --- | --- |
| Root | `github.com/fastabc/fastiam` | Zero-third-party-dep IAM core, `authkit`, `coord`, `store/{memory,kv,storetest}`, `scope`, `policy`, `iam`, `audit`, `pdp`, `httpapi` |
| Authz Wire | `github.com/fastabc/fastiam/api/gen/authzv1` | Protobuf & gRPC wire stubs shared symmetrically by `pdp/grpcpdp` and `sdk/pdpclient` |
| Argon2id | `github.com/fastabc/fastiam/hasher/argon2` | PHC `$argon2id$v=19$...` password hasher implementing `password.Hasher` |
| GORM Store | `github.com/fastabc/fastiam/store/gorm` | Driver-free 18-table SQL backend with `TableOptions` (`Schema`/`Prefix`/`NoPrefix`) and multi-dialect migrations |
| Redis Coord | `github.com/fastabc/fastiam/coord/redis` | Distributed `EphemeralStore`, Lua-atomic `Limiter`, and Pub/Sub `RevisionBroadcaster` (`UniversalClient`) |
| PDP Client | `github.com/fastabc/fastiam/sdk/pdpclient` | Zero-server-dep HTTP/gRPC mTLS client + `Guard` (`ModeLocal` / `ModeShadow` / `ModeEnforce`) |
| gRPC PDP | `github.com/fastabc/fastiam/pdp/grpcpdp` | TLS 1.3 mTLS SPIFFE gRPC server wrapping `pdp.DecisionService` (zero `sdk/pdpclient` dependency) |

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

## Storage Prefixing & Namespace Isolation

### SQL (`store/gorm`)

`store/gorm` imports zero concrete SQL drivers; hosts supply their own GORM dialector (`postgres`, `mysql`, `sqlite`, etc.) and configure table isolation via `store.TableOptions`:

```go
// 1. Table prefix (trailing "_" appended automatically: "app_auth" -> "app_auth_realms")
st, err := gormstore.New(db, gormstore.Options{
	Dialect: "postgres",
	Tables:  store.TableOptions{Prefix: "app_auth"},
})

// 2. Dedicated PostgreSQL schema without table prefix ("iam"."realms", auto-creates schema on Migrate)
st, err = gormstore.New(db, gormstore.Options{
	Dialect: "postgres",
	Tables:  store.TableOptions{Schema: "iam", NoPrefix: true},
})
```

Non-empty `Schema` is rejected fail-closed with `domain.ErrInvalid` on dialects without SQL schema support (SQLite, MySQL, MariaDB, TiDB). Migrations record state in `_<prefix>migrations` and seamlessly adopt legacy `_<prefix>iam_migrations` tables on upgrade.

### KV (`store/kv`)

Use `kv.Open` (which validates prefixes via `kv.ValidatePrefix`) to mount multiple isolated or nested namespaces (e.g. `"prod/app-a/iam/"` and `"prod/app-a/"`) with zero CAS interference:

```go
st, err := kv.Open(kv.NewMemoryBackend(), kv.WithPrefix("prod/app/iam"))
```

Custom `kv.Backend` implementations provide a minimal 5-method SPI (`Get`, `List`, `CommitCAS`, `Watch`, `Close`). `CommitCAS(ctx, prefix, expected, changes)` compares only the full keys present in `expected`, atomically applies `changes` (nil deletes), rejects keys outside `prefix`, and returns `domain.ErrConflict` on stale key versions. Hot lookups (`GetSessionByTokenHash`, `GetCredentialBySecretHash`) and append-only audit/login writes execute in O(1) directly against the backend without full-prefix replay.

## Security Invariants

- **Self-service & CSRF**: Account self-service under `/auth` requires an active human session (checked for expiry, `IdleTimeoutSeconds`, and session binding). `GET /auth/me` accepts supported authenticated credentials. HTTPS strictly requires `__Host-` session cookies with no fallback; cookie-authenticated writes enforce scheme-checked same-origin or `AllowedOrigins` / double-submit CSRF validation.
- **Realm isolation**: Tokens are HMAC-domain-separated per realm and credential kind (`iam_*` prefixes); storage queries unconditionally scope by `realm_id`; PDP checks enforce `client.RealmID != "" && principal.RealmID == client.RealmID`.
- **Immediate revocation**: Account state is never cached across requests; policy mutations advance a monotonic `PolicyVersion` fence broadcast via `coord.RevisionBroadcaster`.
- **Replay & TOCTOU defense**: TOTP codes are deduplicated over the 90s ±1 step window via atomic limiter keys; logins and password rehashes re-verify account state and credential hashes under `LockAccountForLogin`.
- **Fail-closed PDP**: Errors, timeouts, lagging revisions (`revision < AtLeastRevision`), invalid certificates, or forged headers never produce `ALLOW`.

## Development & Releasing

```bash
make check-zero-deps
make check-no-reverse-deps
make check-contracts
make check-release-manifests
make vet-all
make test-all
make test-release-dryrun
```

See [CHANGELOG.md](./CHANGELOG.md) for `v0.2.0` migration notes and [docs/releasing.md](./docs/releasing.md) for the multi-module release workflow.

## License

[MIT](./LICENSE)
