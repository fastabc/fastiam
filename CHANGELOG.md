# Changelog

All notable changes to `fastiam` are documented in this file.

## [v0.4.0]

- Align all 11 modules with Go 1.26.0 and the published FastKit v0.4.0 family; the eight SDKs retain staged publication and the three internal integration modules remain untagged.
- Reuse FastKit object-store changes, network/address, strict JSON and coordination primitives. Keep KV transaction authority and fresh SQL Schema v1; prevent pooled SQLite connections from retaining failed transaction state.
- Normalize realm initialization and preserve explicitly configured scope depth; correct effective resource attribution to include applicable grants and deny precedence.
- Tighten LDAP cancellation and credential-vs-directory-error classification, OIDC issuer/endpoint discovery and IP matching.
- Align native management summary, batch account/binding/session operations, cursor requests and account projections with OpenAPI v1 (0.4.0) and FastUI IAM contracts. Remove duplicate payload fields and the redundant self-session revoke route; preserve per-resource authorization and transaction failure semantics. IdP network probes execute outside the store snapshot. FastUI uses bounded cursor traversal for complete lookup lists, correct batch result reporting and explicit partial-statistics hints.
- Prepare all current SDK installation and release instructions at v0.4.0. Candidate verification is distinct from publication.

## [v0.3.7]

### New API baseline (upgrade from v0.3.5, zero `Deprecated` shims)

- **Pagination unified on `fastkit/pagex`.** Removed `domain.Page[T]` and
  `domain.NewPage[T]`; all store ports, `audit.Recorder`, `iam.InvitationService`,
  and HTTP handlers now return `github.com/fastabc/fastkit/pagex.Page[T]`.
- **Network & authority helpers unified on `fastkit/netx`.** Removed
  `domain.NormalizeIP` (use `netx.ParseRemoteAddr`),
  `httpapi/middleware.NormalizeAuthority`, and `httpapi/middleware.ErrInvalidAuthority`
  (use `netx.ParseAuthority`).
- **Removed dead or superseded public symbols (verified 0 host callers across
  FastMesh, FastGate, and FastWorkQ):**
  - `policy`: `CheckPreloaded`, `CheckOnTx`, `EvaluateOnTx`, `EvaluateBatchOnTx`, `BatchCheck`
  - `scope`: `PurgeOnTx` (use `PurgeSubtreeOnTx` + `NotifyPurged`)
  - `pdp`: `ObserveAuthority`, `NewObservedStoreService` (use `ObserveDecider` + `NewHTTPHandler`)
  - `domain/identity`: `IssuedToken`, `IssuedInvitation`, `RegisteredClient`, `ServiceAccountSpec`
  - `authkit/oauth2`: `VerifyAppleIDToken`, package-level `VerifyIDToken` (use `(*Client).VerifyIDToken`)
  - `iam`: `SetOAuthClient` (use `AuthConfig.OAuthClient`), `SessionCookieName` (use `DefaultSessionBindingResolver`), `OIDCDiscovery.SubjectTypesSupported`
  - `httpapi/middleware`: `CSRF` (use fail-fast `NewCSRF`)
  - `store`: `TableOptions.Normalize` (use `Resolve`)
  - `store/gorm`: `RowLockNone`, `RowLockRangeUpdate`, `DialectAdapter.{Dialect,QuoteIdent}` (and adapter methods); package-level `QuoteIdent` remains.
- **Preserved host SPIs:** `policy.ResourceConstraint.Discoverable(string) bool`
  and `(*kv.Store).WatchRevisions` remain intact.

### SDKs, FastKit v0.3.7, and storage

- Upgrade root and `sdk/pdpclient` (and satellite indirect locks) to **FastKit v0.3.7**;
  root and `store/gorm` remain on **Go 1.25.0** with zero SQL drivers in `store/gorm`.
- Add 8th publishable SDK module **`authkit/geo`** (Go 1.26.0, wrapping
  `fastkit/geo v0.3.7` with strict `netx.ParseRemoteAddr` + `IsNonPublicAddr`):
  `SessionLookup`, `LoadIPFilter`, and `EnrichEnv`. The two dependency layers (2 + 6 SDKs) publish in three tag pushes (`2 + 3 + 3`).
- Add `authkit/ipfilter.NewFromPrefixes` and optional `SessionGeo.{ASN,ASNOrg}`
  (synced with OpenAPI v1 `0.3.7` and FastUI).
- Remove `store/kv` `*MemoryBackend` watch-mirror dual-track and use
  `objstore.Range{KeysOnly: true}` for zero-copy/zero-decryption cache validation
  on `ObjectStoreBackend`. Add internal test module `store/kv/internal/bbolttest`
  covering `fastkit/objstore/bbolt v0.3.7`.
- **Fresh SQL Schema v1.** Consolidate the previous four GORM migration
  revisions into a single complete baseline, including `audit_events_ip_index`.
  Existing databases initialized by older FastIAM releases are not eligible for
  automatic migration, downgrade, or reset. Use a new database or unused
  namespace and preserve old data separately. The retained migration entrypoints
  are fresh-schema initializers, not historical upgrade routines.
- Export `gormstore.CurrentSchemaVersion` (1), `gormstore.VerifySchema` and
  `(*gormstore.Store).VerifySchema` for read-only startup checks when the host
  manages migrations. Require the `sys_kv` marker `meta:schema_version=1`,
  all 18 core tables and no legacy migration table; do not inspect every
  column or index. No compatibility ledger remains.
- Add `checkWrite()` guards across GORM write paths, TiDB/MySQL migration
  locking fixes, and `store/kv` O(1) `TouchCredentialUsage`.

### Security, reliability, and performance

- Harden policy evaluation, ABAC condition validation, role anti-escalation,
  `scope.MoveSubtreeOnTx` realm anchors, `pdp.NewHTTPHandler`, dynamic mTLS
  rotation (`WithGetCertificate`, `WithGetConfigForClient`, `WithMaxConnectionAge`,
  `pdpclient.Options.GetClientCertificate`), `middleware.StepUp` (`401`/`403` +
  `STEP_UP_REQUIRED`/`STEP_UP_TOTP_REQUIRED`), `middleware.NewCSRF` authority
  matching, OIDC/LDAP/OAuth link checks, and `iam.TokenPolicy.StepUpPrefix`.
- Add 4-Tier admin capability APIs (`TierSimple`, `TierStandard`, `TierScoped`,
  `TierEnterprise`, `TierPreset`, `CapabilitiesResponse`) and strict JSON
  validation across admin/identity endpoints; remove `oidc`/`machine` client kind
  aliases in `httpapi/admin`.
- Optimize ABAC hot paths with zero-alloc `Condition.matches`, zero-copy
  `EvalContext.Lookup`, pre-sorted `childrenByParent`, and deduplicated
  `ValidateRoleWrite` lookups. Split all non-generated Go source files exceeding
  750 lines (`authkit/oauth2/catalog`, `authkit/ldap`, `authkit/oauth2/driver_standard`,
  `iam/realm`, `policy/engine`).
- Coordinate cross-repo FastUI cleanup (`packages/auth-ui` and `plugins/iam`):
  removed `createFastIAMAuthAdapter`, unified step-up `{ proof }`, gated all
  4 workbenches & drawers by capabilities/permissions, and synced Geo ASN fields.

### Release-review follow-ups

- Keep MFA and OAuth binding state consistent across coordination failures,
  concurrent policy updates and transactional completion; preserve accurate
  error semantics. Preserve policy revisions across nested GORM rollback,
  and strengthen the bbolt reconnect regression. Enforce credential identity and
  unique-key consistency across supported SQL engines.
- Make PDP cancellation and dynamic TLS configuration lifecycle consistent.
  Test the real cross-SDK mTLS authorization contract in the source cohort
  and again against actual released pins.
- Align FastUI native capability discovery, step-up handling and OAuth client
  types with the backend; no separate FastIAM web client is introduced.
- Enforce direct SDK consumer dependencies, the staged root/wire-first
  release matrix, historical API policy identity and the new v0.3.7 baseline.
  Update the MySQL integration-test driver to v1.6.1.
- Host upgrade notes: FastMesh and FastWorkQ migrate remaining network helpers
  to FastKit netx; FastGate uses FastUI's createHttpAuthAdapter when upgrading
  the auth-ui package. No historical compatibility wrappers are restored.

## [v0.3.5]

### Upgrade from v0.3.1

- **Breaking Go API change.** Replace `Runtime.IAM` with `Runtime.Identity`,
  including `identity.Config{Auth: rt.Identity}` in host integrations.
  The authentication service remains `*iam.AuthService`.
- **Step-Up error codes.** The identity handler now returns `STEP_UP_REQUIRED`
  or `STEP_UP_TOTP_REQUIRED` instead of `ERR_STEP_UP_REQUIRED`, matching the
  admin handler. `middleware.StepUp` keeps `ERR_STEP_UP_REQUIRED`. FastUI
  accepts all three codes.
- **Removed `kv.NewStore`.** Use `kv.Open`, which reports backend and option
  errors immediately instead of on the first operation.
- **SQL databases on v0.1.x must migrate through v0.3.1 first.** The GORM
  store no longer adopts the v0.1.x `_<prefix>iam_migrations` table.
- **KV upgrade requires a coordinated cutover.** Back up the namespace and
  stop every older writer before starting v0.3.5. Each non-empty batch now
  checks and advances `meta/transaction_epoch` alongside its record changes.
  Allow one additional transaction slot. This generation is separate from
  the policy revision. See the [storage guide](docs/object-store.md).

### SDK and dependencies

- Adopt FastKit v0.3.5 while keeping the root Go 1.25.0 minimum and
  FastKit-only dependency graph.
- Update gRPC v1.86.0, protobuf v1.36.12, go-redis v9.24.1 and
  x/crypto v0.62.0. Their affected SDK modules require Go 1.26.0;
  the root and GORM SDK retain Go 1.25.0.
- Update isolated SQL integration drivers to MySQL v1.11.0 and pgx v5.14.1,
  retaining GORM v1.31.2 and keeping database drivers outside the SDK.
- Pin the GORM module to x/text v0.41.0 to retain Go 1.25 compatibility.

### Administration and identity

- Manage human and service accounts through the native `/accounts` route.
  It requires `iam:accounts.read` or `iam:accounts.write` according to the operation.
- Treat password reset, MFA reset and ABAC attribute changes as delegation of
  the target account's access. The actor must be able to create every binding
  and grant the account holds directly or through its groups, so
  `iam:accounts.write` alone cannot take over a more privileged account.
- Mount the native administration handler with transaction-bound authorization,
  server-enforced Step-Up, feature flags and an explicit host security hook.
- Enable cookie-only HTTPS login, profile/password self-service and authorized
  invitation redemption as explicit identity-handler options.
- Document current-session flags, optional GeoIP data and assignment subject
  metadata in OpenAPI. Keep login identifiers and audit targets present as
  strings, including when empty. Enrich only the requested login-event page
  unless text search needs account or location data across the realm.

### Storage and coordination

- Attach FastKit object stores through an explicit physical namespace. Remote
  reads use authority, and oversized CAS batches fail without partial writes.
  Shared durable storage does not replace cross-replica coordination.
- Add `coord/objstorecoord`, an object-store-backed `coord.Coordinator` using
  exact-revision CAS single-use deletes, atomic window limiters, and
  watch-backed revision broadcasts so hosts sharing an object store do not
  require a separate Redis cluster. Preserve `objstore.ErrFenceRejected` across
  `store/kv.ObjectStoreBackend` and map fenced write loss to HTTP 503.
- Resume in-memory KV policy watches after unrelated activity compacts their
  history. Roll back canceled nested SQL writes and their policy increments
  even when the parent transaction continues and commits.

### Reliability and compatibility

- Validate the new API baseline against the complete v0.3.1 cohort. Keep the
  explicitly reviewed root migration and additions, preserve handler
  comparability, and reject unexpected changes in any of the seven modules.
- Align audit actor attribution with identity and realm; separate concurrent
  policy snapshot builds by both policy and registry generation. Use the
  configured clock consistently for batched PDP decisions.
- Tighten authentication startup, logout error propagation, authoritative
  realm reads, and password encoding validation. Harden HTTP and gRPC PDP
  response boundaries, trust-domain configuration, shadow observation
  lifecycle, and cancellation semantics.
- Reuse FastKit watch recovery for object-store coordination, preserve fencing
  errors, and close subscription/transaction cancellation gaps. Keep nested
  transaction revision results consistent and bound storage watch lifetimes.
- Expand native FastUI identity and admin contract tests. The plugin and
  shared authentication UI remain independently distributed by FastUI.
- Reorganize oversized IAM tests by responsibility, apply `gofmt` across the
  source tree and enforce it with `make fmt-check` as part of `make check`.

## [v0.3.1]

### SDK

- Preserve the immutable platform root when rebuilding an authoritative KV
  snapshot containing child scopes. Persist the root with the first actual
  change in the same CAS transaction, maintaining scope-tree and revision
  invariants across independent storage readers and reopen. Verified with
  remote-backend contract tests and FastMesh's real isolated etcd integration.
- Verify published SDK tags with an explicit immutable-tag external artifact
  prefetch. Pin full public API checks to the previous complete v0.3.0 cohort
  throughout staged v0.3.1 publication; never select partially published tags
  as a comparison baseline.

## [v0.3.0]

### SDK

- Adopt FastKit v0.3.2 in the root SDK and participating adapters. The Go
  minimum remains 1.25.0; the root still requires only the standard library
  and FastKit. The independent PDP client reuses FastKit bearer extraction
  and bounded reads without importing the IAM server or optional FastKit
  submodules.
- Harden OAuth/LDAP account provisioning under concurrent callbacks: recheck
  external-subject ownership and email conflicts transactionally, keep
  duplicate provisioning idempotent, and preserve explicit linking policy.
  GORM external-identity claims no longer overwrite another account's owner.
- Respect provider metadata cache directives for OIDC Discovery and JWKS:
  default 10 minutes, cap positive lifetimes at one hour, do not reuse
  non-cacheable responses, and retain bounded refresh behavior for cached
  JWKS. Harden login error handling and fail startup on invalid hasher/CSRF
  configuration.
- Make KV authorization-critical reads, snapshots and write/fence operations
  consult the authoritative backend rather than a potentially delayed watch
  mirror. Preserve indexed ordinary management reads and affected-key CAS;
  improve consistent-snapshot decoding and watch synchronization. Tighten SQL
  transaction rollback and TiDB snapshot handling.
- Correct policy scope expansion for overlapping exact/inherited grants and
  preserve independent scope-schema ownership; make runtime shutdown
  idempotent and safe under concurrent calls. Fix Redis revision subscriber
  high-water notifications.
- Align native identity HTTP responses with their OpenAPI schemas, including
  account/session metadata, step-up and MFA fields, and administrative
  binding/grant vocabularies. Return policy-denied MFA disablement as
  forbidden; round Retry-After delays up; use the HTTPS OAuth-link cookie
  names consistently. Prevent a PDP authority from mutating a shared
  forwarding route template; bound client response reads.
- Adopt FastRelease v0.1.5 and staged independent SDK qualification.
  Preserve release-tag immutability, validate public Go API compatibility,
  and require explicit passing identity response and permission vocabulary
  contract tests. Maintain the optional Redis, GORM, Argon2, wire and gRPC
  module boundaries; internal integration-test modules remain unpublished.

### Integration

- Hosts embedding FastIAM should retain trusted proxy, shared persistent
  storage and realm isolation boundaries. Custom distributed KV implementations
  must provide authoritative reads, consistent List snapshots and atomic
  key-set CAS; asynchronous Watch notifications are not proof of authorization.
- FastUI remains a separate repository: the IAM plugin and shared authentication
  UI consume the corrected contract, and are not published by this SDK release.
- The v0.3.0 SDK cohort publishes seven Go modules in dependency order.
  Only install module versions whose tags are publicly available. See the
  [release procedure](docs/releasing.md) for exact independent verification.

## [v0.2.0]

### Development API changes before v0.2.0

1. **PDP Wire Module Decoupling (`api/gen/authzv1` & `pdp/grpcpdp`)**
   - Protobuf and gRPC wire definitions moved to standalone module `github.com/fastabc/fastiam/api/gen/authzv1`.
   - `github.com/fastabc/fastiam/pdp/grpc` was renamed to `github.com/fastabc/fastiam/pdp/grpcpdp` and no longer imports `sdk/pdpclient`.
   - Removed FastDash migration shims: `pdp.LegacyDecisionIDHeader`, `pdp.WithLegacyDecisionHeader`, and `WithLegacyFastDashService`. Only canonical `X-FastIAM-Decision-ID` and `fastiam.authz.v1.AuthorizationService` remain.
2. **Domain Purity & Host-Agnostic Contracts**
   - `domain/...` no longer imports `net/http`. `RequestMetaForRequest` moved to `httpapi/middleware.RequestMetaForRequest`.
   - Removed host-specific topology fields (`TenantID`, `SiteID`, `SiteModule`, `RouteRevision`) from `domain/identity.ClientCredentialsGrant` and `OAuthResource`; replaced with generic `Audience` and `Attributes map[string]string`.
   - Removed built-in host permission namespaces (`tenant:`, `site:`, `pool:`) from `domain/identifiers.go` and `policy/permission.go`. Hosts should register their own business permissions via `policy.Registry`.
   - Moved audit pagination filter to `store/filters.go`; renamed `domain/audit.LoginInput` to `LoginEventInput` and `store.ErrScopeAnchoredByTenant` to `store.ErrScopeAnchored`.
   - `domain/identity.AuthResult.Token` is now tagged `json:"-"` so domain objects never accidentally serialize plaintext bearer tokens; `httpapi/identity` emits `token` via its explicit transport DTO.
   - Strong-typed enums across domain structs and store filters (`SubjectType`, `Effect`, `CredentialType`, `ScopeKind`, `ClientKind`, `IdPKind`, `AdminState`).
3. **Token Policy SSOT & Secret Types**
   - Removed `authkit/password/token_ring.go` (`DomainTokenPolicy` and `fastkit/cryptox` aliases). Use `iam.TokenPolicy` (`iam/token_policy.go`) as the single source of truth.
   - Standardized all default token and cookie prefixes to `iam_*` (removing legacy `fd_*` prefixes). Coordinate session/token rotation windows when upgrading existing deployments.
   - `iam.AuthConfig` signing and encryption keys now accept `[]byte` (aligned with `fastiam.SingleRealmConfig` / `MultiRealmConfig`).
   - Removed unused `TablePrefix` field from `fastiam.MultiRealmConfig`; configure table naming on the store constructor (`gormstore.Options{Tables: store.TableOptions{...}}`).
4. **Storage Port & Backend Contracts**
   - Short-lived auth token operations (OAuth authorization codes, OAuth access tokens, password resets, account token revocation, and expiry pruning) are consolidated into `store.AuthTokenStore`.
   - `store/gorm` no longer depends on any concrete SQL driver (`glebarez/sqlite` moved to `store/gorm/internal/sqlitetest`). Hosts supply their own GORM dialector.
   - `store.TableOptions` adds `Schema` (PostgreSQL), `NoPrefix`, and automatic trailing `_` normalization for `Prefix` via `Resolve()`. SQLite/MySQL/MariaDB/TiDB reject non-empty `Schema` with `domain.ErrInvalid`. Migration tracking table unified to `_<prefix>migrations` with automatic adoption of legacy `_<prefix>iam_migrations`.
   - `store/kv.Backend` trimmed to 5 methods (`Get`, `List`, `CommitCAS`, `Watch`, `Close`); `CommitCAS` checks only keys present in `expected` (key-set CAS). Use `kv.Open` / `kv.ValidatePrefix` for validated namespaces.
5. **OAuth2 & Catalog Modularization**
   - Bilingual provider catalog moved to `github.com/fastabc/fastiam/authkit/oauth2/catalog` (`PresetCatalog`, `AllProviderDescriptors`, `LookupPresetDescriptor`).
   - `NewProvider` and `ValidateEndpointURL` now use functional options (`WithProviderAllowPrivateIPs`, `WithProviderAllowLoopback`, etc.); outbound OAuth calls deny loopback addresses by default (`AllowLoopback: false`).
   - `authkit/ipfilter`: removed redundant `AllowedAddr` alias (use `Allow`).
   - `store/errors.go`: removed `ErrScopeAnchoredByRealm` alias (use `ErrScopeAnchoredRealm`).

### Security Fixes

- **Platform reserved boundary wildcard bypass (`F-SEC-01`)**: `domain.IsPlatformReservedWith` now blocks wildcard patterns (`"module:*"`) covering custom `extraResourcePrefixes`.
- **Multi-realm empty `realmID` isolation (`F-SEC-02`)**: All `store/gorm` realm-scoped queries unconditionally filter by `realm_id = ?` and fail closed on empty `realmID`.
- **CSRF hardening (`F-SEC-03`)**: `httpapi/middleware.CSRF` / `NewCSRF` enforces protocol scheme matching (blocking HTTP→HTTPS downgrade), rejects duplicate `Origin`/`Sec-Fetch-Site` headers, supports `AllowedOrigins` with `same-site`/`cross-site` requests, and fails closed on invalid allowlists.
- **OAuth SSRF & endpoint change protection (`F-SEC-04`)**: Outbound OAuth requests default to `AllowLoopback: false`; `iam.IdPService` requires re-entering secrets when `Issuer`, `PKCE`, or auxiliary URLs change.
- **OIDC & PayPal identity verification (`F-SEC-05`)**: Fixed PayPal `EmailVerified` cross-entry carryover, added strict `azp`/`crit`/`typ` checks to `VerifyIDToken`, verified `id_token`/`nonce` for generic OIDC providers with JWKS, and sanitized `AvatarURL`.
- **LDAP SSRF, StartTLS & BER DoS (`F-SEC-06`)**: Wired `fastkit/netx/ssrf.NewDialer`, rejected buffered plaintext before StartTLS upgrade, capped BER packets at 1 MiB with progressive reads, and bounded search packet/byte totals.
- **Session, Step-Up & rehash hardening (`F-SEC-07`)**: Unified `verifyActiveHumanSession` with `IdleTimeoutSeconds` and `BindingKey` checks; added rate limiting to Step-Up, `SelfRegister`, and `ChangePassword`; moved password rehash inside `LockAccountForLogin`; added dummy hash timing guard on missing accounts.
- **TOTP & PBKDF2 bounds (`F-SEC-08`)**: Enforced 128-bit minimum TOTP secret length (`MinSecretBytes = 16`); enforced `MaxPasswordBytes` and raised PBKDF2 default iterations while retaining backward-compatible verification.
- **Policy & account state fail-closed (`F-SEC-09`)**: Unknown `Account.AdminState` fails closed (`disabled`); `actorCoversWildcard` checks inherited parent `roleScope` and machine `ExactScope`; hardened Role/Binding/Grant write validators.
- **HTTP identity handler hardening (`F-SEC-10`)**: Redacted unknown/internal errors to `503 ERR_SERVICE_UNAVAILABLE`, emitted `Retry-After` on `429` and `413` on oversized bodies, bounded `POST /auth/oauth/links/{provider}/callback` form parsing to 64 KiB, and fixed `POST /auth/logout` session revocation for `X-API-Key` and cookie sessions.
- **Snapshot & cascade integrity (`F-SEC-11`, `F-SEC-12`)**: Blocked writes/locks inside `WithSnapshot` (`store.ErrReadOnlySnapshot`), added TiDB stale-snapshot fence to `WithPolicyTx`, fixed `RevokePendingAccountInvitations` empty-arg/cross-account matching, and brought `store/memory` & `store/kv` to full cascade/recycle-bin/12-collection parity with `store/gorm`.

### Reliability, Architecture & Tooling

- Consolidated repository maintenance behind `tools/iam.py`; exact per-module release checks, independent candidate consumers, SDK release notes and read-only release planning. CI verifies root and nested tags plus mandatory live backend test evidence.
- Wired `coord.RevisionBroadcaster` into `policy.Engine.StartRevisionSync` and `fastiam.Runtime` with clean shutdown in `Runtime.Close()`.
- Refactored `authkit/oauth2` into pluggable `Driver` SPI + singleflight TTL JWKS/OIDC Discovery caches + fixes for Naver/QQ string `expires_in`, Azure AD B2C issuer, VK/QQ error handling, Shopify `2025-10`, and eBay `ebay.Endpoint`.
- Upgraded `store/memory` to lock-free atomic CoW snapshots and `store/kv` to Watch-synced CoW mirrors with O(1) indexed hot paths.
- Hardened `store/gorm` across SQLite (`BEGIN IMMEDIATE`), MySQL (`NeedsMySQLRowsAffectedRecheck`, idempotent indexes), PostgreSQL (SQLSTATE error mapping, schema isolation), and TiDB (sentinel locks, stale-snapshot fence).
- Upgraded `coord/redis` to `UniversalClient` + Pub/Sub shared hub + config-change bucket reset matching `coord/memory`, backed by new `coord/coordtest` and expanded `store/storetest` conformance suites.
- Updated `api/openapi/v1/{identity,pdp,admin}.json` to `0.2.0` and synchronized `fastui/plugins/plugin-iam` contracts.

### Release-readiness review

- Align the native identity response and OpenAPI with FastUI: explicit credential kind and optional human-session MFA status.
- Describe the embedded OAuth authorization server by its actual supported capabilities, rather than claiming full OpenID Provider support.
- Separate storage table options, KV mirror lifecycle and authenticated OAuth linking without removing public entry points.
- Verify the seven SDK modules independently and require live PostgreSQL, MySQL and Redis conformance evidence. The internal SQL integration modules are not published.
- Normalize test names by behavior and retain explicit release gates. Local candidate archives are not public releases.
- Preserve the host SQL pool when wrapping an initialized GORM connection; release wrapper-owned prepared statements without closing borrowed resources, including failed migrations.
