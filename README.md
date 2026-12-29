# FastIAM

English | [中文](README.zh.md)

[![Go Reference](https://pkg.go.dev/badge/github.com/fastabc/fastiam.svg)](https://pkg.go.dev/github.com/fastabc/fastiam)
[![CI](https://github.com/fastabc/fastiam/actions/workflows/ci.yml/badge.svg)](https://github.com/fastabc/fastiam/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/fastabc/fastiam)](https://github.com/fastabc/fastiam/releases)

**Embeddable identity and access management for Go applications.**

FastIAM gives your application identity, authentication, realm isolation,
RBAC + ABAC authorization and policy decisions without requiring a separate
IAM server. It uses Go 1.25.0+; the core depends only on the standard library
and [FastKit](https://github.com/fastabc/fastkit). Database drivers, Redis,
Argon2id and gRPC are optional modules.

## What you get

| Capability | Use it for |
| --- | --- |
| Identity & authentication | Accounts, password login, sessions, MFA, personal access tokens, service credentials, invitations and OAuth/OIDC provider login |
| Realms & scopes | Independent identity realms and hierarchical, host-defined resource scopes |
| Authorization | Roles, bindings, permissions and conditional policies, with consistent policy revisions and fail-closed decisions |
| Policy decision point (PDP) | In-process decisions or HTTP/gRPC policy checks for other services |
| Storage & coordination | Memory, KV or SQL persistence, with in-process, object-store or Redis coordination |
| Management integration | Mountable `net/http` identity and administration endpoints, middleware, audit records and optional [FastUI](https://github.com/fastabc/fastui) IAM plugin |

FastIAM is a library, not a hosted identity service or a turnkey admin
application. The host owns its business resources, permission registry,
routing, deployment and UI. FastIAM supports outbound OAuth/OIDC login and an
embedded OAuth authorization server; the latter is not a full OpenID Provider.

## Identity and authorization model

| Concept | Responsibility |
| --- | --- |
| Realm | Isolates accounts, credentials, groups and policies for an identity population |
| Scope | Names a business container within a realm, such as a tenant or project |
| Permission | Describes an application capability, for example `content:article.read` |
| Role | Reusable permission rules, optionally constrained by scope and conditions |
| Binding | Assigns a role to an account or group at a particular scope |
| Resource | Identifies a business object under its containing scope without requiring an IAM row for every object |

Keep staff and customers in separate realms, and bind content editors to
a project. Inheritable bindings extend to eligible descendants. Typed scope
schemas describe hierarchies; the registry supplies a shared permission
vocabulary. The host owns business objects and resource relationships.

## Getting started

FastIAM v0.3.7 uses FastKit v0.3.7. Root and GORM require Go 1.25.0. The
wire, Redis, Argon2, gRPC server, PDP client and Geo modules require Go 1.26.0.

```sh
go get github.com/fastabc/fastiam@v0.3.7
```

Optional modules use the same version independently, for example
`go get github.com/fastabc/fastiam/store/gorm@v0.3.7` or
`go get github.com/fastabc/fastiam/authkit/geo@v0.3.7`. Tags are published in
dependency order; check the [published tags](https://github.com/fastabc/fastiam/tags)
for each module before installing it.

**Upgrading from v0.3.5:** `v0.3.7` establishes a clean API baseline (no
`Deprecated` shims). Replace `domain.Page`/`domain.NewPage` with
`fastkit/pagex`, `domain.NormalizeIP` with `fastkit/netx.ParseRemoteAddr`,
`middleware.NormalizeAuthority` with `fastkit/netx.ParseAuthority`, and
`middleware.CSRF` with `middleware.NewCSRF`. See the
[v0.3.7 changelog](CHANGELOG.md#v037) for the complete removal list and
`authkit/geo` / `bbolt` additions.

### Embed a single realm

```go
package main

import (
    "crypto/rand"
    "log"
    "net/http"

    "github.com/fastabc/fastiam"
    "github.com/fastabc/fastiam/authkit/password"
    "github.com/fastabc/fastiam/domain/authz"
    "github.com/fastabc/fastiam/httpapi/identity"
    "github.com/fastabc/fastiam/policy"
    "github.com/fastabc/fastiam/store/memory"
)

func main() {
    secret := make([]byte, 32)
    if _, err := rand.Read(secret); err != nil {
        log.Fatal(err)
    }

    permissions := policy.NewRegistry()
    permissions.Register(authz.Permission{
        Code: "content:article.read",
    })

    rt, err := fastiam.NewSingleRealm(memory.New(), fastiam.SingleRealmConfig{
        RealmID:       "system",
        SigningSecret: secret,
        ScopeKinds:    []string{"tenant", "project"},
        Hasher:        password.DefaultHasher(),
        Permissions:   permissions,
    })
    if err != nil {
        log.Fatal(err)
    }
    defer rt.Close()

    handler, err := identity.NewHandler(identity.Config{
        RealmID: "system",
        Auth:    rt.Identity,
    })
    if err != nil {
        log.Fatal(err)
    }
    mux := http.NewServeMux()
    mux.Handle("/auth/", handler)

    // Mount mux with your application's HTTP server.
    _ = mux
}
```

This example creates an ephemeral runtime and mounts the identity handler;
it does not provision accounts or start a server. In production, inject
persistent secrets and storage, configure TLS and trusted proxy boundaries,
and explicitly provision users, scopes and business permissions.

For multiple independently managed identity populations, use
`fastiam.NewMultiRealm(store, fastiam.MultiRealmConfig{...})` and let the
host select the realm at its authenticated boundary. Do not treat a scope
or a tenant ID as an implicit realm.

### Authorize application operations

Authenticate requests, resolve the target scope from trusted host data, and
use `Runtime.Check` or `RequirePermission`. Use `Runtime.Evaluate` for resource
attributes and conditions. Errors and denied decisions must prevent the
protected operation; UI visibility is not authorization. Preserve cookie and
CSRF boundaries. To mount the administration handler, import
`github.com/fastabc/fastiam/httpapi/admin`. It defaults to the system realm
and verifies the credential and operation permission in the same
authoritative snapshot or write transaction.

```go
management, err := admin.NewHandler(admin.Config{Runtime: rt})
if err != nil {
    log.Fatal(err)
}
mux.Handle("/api/v1/", http.StripPrefix("/api/v1", management))
```

The [admin OpenAPI contract](api/openapi/v1/admin.json) shows account and
group management, grants, audit and session revocation under this mount.
Use `management.Operations()` for the routes actually mounted with the chosen
features and realm mode. Paths are relative to the mount. A listed route is
not permission to invoke it, and a mutating route does not make this replica
an authorized writer.

Both identity and admin handlers accept an optional
`GeoLookup` callback for session locations. The admin handler also uses it
for login and audit events. A login-event text search may call it for every
event in the target realm, so use a local lookup.

For a single system realm, an already-authenticated host
can call `management.SelfDisplayPermissions(ctx)` to get the current caller's
eligible mounted permission codes. It revalidates the original credential
and policy against one authority snapshot. Do not use this presentation result
to bypass request authorization, step-up, or HA writer fencing.
Use the identity handler's `CookieOnly: true` on HTTPS when browsers must
never receive session tokens in JSON. Profile/password updates are opt-in;
to enable invitation redemption, pass `management.Invitations()` to the
identity handler. A realm selector is not proof of authorization. A custom
`HostSecurity` middleware must authenticate and enforce CSRF together;
never substitute an account ID or trusted-looking HTTP header.

## Architecture

```text
Host application
  ├─ HTTP identity handler / middleware / FastUI adapter
  ├─ IAM runtime: identities, sessions, realms, invitations, audit
  ├─ Policy engine: roles, scopes, conditions, decision service
  └─ Storage + coordination ports
       ├─ memory / KV / GORM
       └─ memory / object-store / Redis coordinator

Other services → HTTP or gRPC PDP → policy engine
```

The runtime exposes `Identity`, `Realms`, `Scopes`, `Policy`, `Audit`,
`Invitations`, `OIDC` and `PDP`. `Runtime.Close` stops revision synchronization
before calling `Store.Close`. The host closes any injected coordinator and
borrowed backend separately.

### Optional Go modules

Import paths are relative to `github.com/fastabc/fastiam`.

| Module | Purpose |
| --- | --- |
| Root | IAM runtime, policy, auth primitives, memory/KV, `coord/objstorecoord`, HTTP handlers |
| `api/gen/authzv1` | Shared protobuf and gRPC wire contract |
| `hasher/argon2` | Argon2id password hashing |
| `store/gorm` | SQL store, without a bundled concrete SQL driver |
| `coord/redis` | Distributed ephemeral state, rate limiting and revision notifications |
| `pdp/grpcpdp` | gRPC policy decision server |
| `sdk/pdpclient` | Remote HTTP/gRPC decision client and guard |

The client shares generated wire types, but does not import the IAM server.
In the current source it uses FastKit’s `httpx` and `jsonx` packages for
bearer credentials and bounded JSON decoding. No optional FastKit
submodule is required. See the [SDK manifest](sdk/pdpclient/go.mod) for the exact pin.

### Authentication and service authorization

The runtime manages passwords, TOTP, sessions and credentials. It supports
external OAuth/OIDC and LDAP identity providers. The embedded OAuth service
supports authorization-code (PKCE) and client-credentials flows, not ID-token
issuance.

For distributed applications, the optional PDP exposes authenticated HTTP/gRPC
checks. Client modes: local, shadow (observe remote decisions while local
policy remains authoritative), and enforce (fail closed when remote decisions
are unavailable).

## Choosing storage

- **Memory:** local development or ephemeral tests.
- **KV:** host-supplied `kv.Backend`, using `kv.Open` with a validated
  namespace. All reads consult authority (with `KeysOnly: true` version-only
  validation on cache hits for `ObjectStoreBackend` to skip payload copies and
  decryption). Authentication-critical reads, snapshots and transaction/fence checks
  never use an asynchronous mirror for authorization. Commits use
  atomic compare-and-set (CAS) on affected keys and a namespace-wide transaction
  generation, plus the policy revision where applicable. The transaction
  generation serializes mutations across independent Store instances without
  conflating storage writes with policy changes. A distributed backend must supply authoritative reads,
  consistent List snapshots and atomic key-set CAS; Watch notifications alone
  do not establish current authorization.
- **FastKit object store:** [attach a memory, file, bbolt or etcd store](docs/object-store.md) using an explicit physical namespace. Shared storage alone does not share one-time proofs across replicas.
- **SQL:** supply your own GORM dialector and use `gormstore.New`.
  Set `store.TableOptions` for table prefix or PostgreSQL schema isolation.
  Use SQL persistence and optional Redis coordination for multi-instance hosts.
  If migrations are managed separately, start with `Options.AutoMigrate: false`
  and require `st.VerifySchema(ctx)` before serving. FastIAM v0.3.7 uses a new,
  consolidated SQL Schema v1 (`gormstore.CurrentSchemaVersion == 1`).
  Verification is read-only: require `meta:schema_version=1` in the namespace's
  `sys_kv` table, all 18 core tables, and no legacy migration table. It does
  not inspect every column or index. Use a fresh database or unused namespace;
  databases initialized by earlier FastIAM releases are not automatically
  migrated or reset. Existing data must be preserved and handled separately.

Real PostgreSQL, MySQL, SQLite and Redis conformance tests are available;
the SQL adapter also supports MariaDB and TiDB dialects, which require
environment-specific qualification.

For multiple instances, use shared persistent storage and a shared
`coord/objstorecoord` or Redis coordinator for one-time state, rate limits
and revision updates. Redis supports standalone,
Sentinel and Cluster; it is not the authoritative store. Keep signing keys and
permission definitions consistent across instances. Define connection ownership,
table namespaces and migrations in the host lifecycle. PostgreSQL supports
a dedicated schema; other dialects use table prefixes.

See [OAuth/OIDC providers](docs/oauth-providers.md) for provider configuration
and [OpenAPI contracts](api/openapi/v1/) for integration endpoints.
The FastUI plugin is maintained separately; the native identity contract
includes credential kind and optional human-session MFA status.

## Development

```sh
make test-native check GO=/path/to/go1.27.5
# Offline read-only release gate via fastrelease v0.1.5 (requires fastrelease; no tags or publication)
make release-check GO=/path/to/go1.25.0
make release-check GO=/path/to/go1.26.0
```

See [maintenance tools](tools/README.md), [release workflow](docs/releasing.md)
and [CHANGELOG](CHANGELOG.md). The independent-consumer gate is separate
from real publication.

## License

[MIT](LICENSE)
