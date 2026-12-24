# fastiam

[English](./README.md) | 中文

[![Go Reference](https://pkg.go.dev/badge/github.com/fastabc/fastiam.svg)](https://pkg.go.dev/github.com/fastabc/fastiam)
[![CI](https://github.com/fastabc/fastiam/actions/workflows/ci.yml/badge.svg)](https://github.com/fastabc/fastiam/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/fastabc/fastiam)](https://github.com/fastabc/fastiam/releases)

`fastiam` 是一个独立的模块化 Go 身份与访问管理（IAM）、RBAC+ABAC 策略引擎以及 Fail-Closed 策略决策点（PDP）基础库。

根模块（`github.com/fastabc/fastiam`，Go `1.25.0+`）保持**零第三方依赖**，仅依赖 Go 标准库与 `github.com/fastabc/fastkit`。数据库驱动、Redis、Argon2id 与 gRPC 等重型依赖全部隔离在拥有独立 `go.mod` 的可选子模块中。

## 核心特性

- **双模式门面**：提供 `NewSingleRealm`（单租户开箱即用）与 `NewMultiRealm`（完整多 Realm 隔离，支持注入自定义 `ScopeSchema`、`ScopeAnchorGuard`、`RealmUpdateGuard`、`SessionBindingResolver`、`ClientGrantResolver`、`Tracer` 与 `Coordinator`）。
- **纯领域契约（`domain/`）**：`domain/...` 彻底剥离 `net/http` 依赖；全面强类型化枚举（`SubjectType`、`Effect`、`CredentialType`、`ScopeKind`、`ClientKind`、`IdPKind`、`AdminState`），`ClientCredentialsGrant` 保持宿主拓扑无关（`Audience` + `Attributes`）。
- **Realm 与 Scope 隔离**：支持 Realm 退役 ID 保留、任意深度物化路径 Typed Scope Tree（创建与移动均强制 700 字节路径上限）、带 `deletedEpoch` 隔离的软删除回收站及同事务锚点守卫。
- **6 步 RBAC + ABAC 策略引擎（`policy/`）**：基于单调递增 `PolicyVersion` 的只读编译快照缓存与 `fastkit/syncx.Singleflight` 合并重建、接入 `coord.RevisionBroadcaster` 的多副本主动失效（`StartRevisionSync`）、主体倒排索引、有界 ABAC 条件 AST（深度 ≤16、节点 ≤128、基于 `fastkit/ruleset.IPSet` 的 CIDR 匹配、对 NaN/Inf/畸形规则 Fail-Closed）、`ResourceConstraint` SPI、通配符防提权校验、`DryRun` 影响评估、零 Trace 分配的 `CheckDecisionsOnSnapshot` 以及 `EvalSession`。
- **认证原语（`authkit/`）**：
  - `password`：`PBKDF2Hasher`（强制 `MaxPasswordBytes` 与区分哈希/验证的迭代基线）、`CompositeHasher`（多算法无重置兼容验证与可选登录重哈希）及复杂度策略。
  - `totp`：RFC 6238 恒定时间 ±1 步长校验、128-bit 最小密钥熵、`matchedStep` 90 秒重放防护与单一事实源恢复码。
  - `oauth2` 与 `oauth2/catalog`：参照 `github.com/golang/oauth2` 内置 52 个主流第三方 OAuth2/OIDC 预设（含通用 `oidc` / `custom`）、可插拔 `Driver` SPI（`WithDriver`）、独立双语参数目录子包 `authkit/oauth2/catalog`、基于 `Singleflight` + TTL 缓存的 OIDC Discovery 与 JWKS 验签（严格校验 `azp`/`crit`/`typ`/`nonce`）、基于 `fastkit/cryptox.RandomBase64URL` 的 PKCE S256 以及默认禁回环（`AllowLoopback: false`）的 `fastkit/netx/ssrf` 外呼防护。详见 [docs/oauth-providers.md](./docs/oauth-providers.md)。
  - `ldap`：纯标准库 LDAPv3 / Active Directory BER 客户端，内置 `fastkit/netx/ssrf` 拨号防护、StartTLS 明文缓冲注入检测与 1 MiB 渐进有界 BER 解析。
  - `ipfilter`：Fail-Closed 的 CIDR/IP 白名单薄壳，底层区间匹配委托 `fastkit/ruleset.IPSet`。
- **会话与账户安全流（`iam/`）**：统一 `iam/token_policy.go`（`iam_*` 令牌前缀）、`[]byte` 签名/加密密钥、HTTPS 下强制 `__Host-` Cookie 无回退、`LockAccountForLogin` 防 TOCTOU（含锁内原子重哈希与哑哈希防枚举）、限流保护的单次 Step-Up 凭证（`GetAndDelete`）、每 Realm 独立 OIDC IdP（原子 PKCE S256 换码与 `client_credentials`）、全管理面事务审计与 `fastkit/cryptox.SecretBox` 静态加密。
- **Fail-Closed PDP（`pdp/`、`pdp/grpcpdp`、`api/gen/authzv1`、`sdk/pdpclient`）**：传输无关 `DecisionService`（`Check`、原子 `BatchCheck` 1..200、`AtLeastRevision`）、后置围栏指标/追踪包装 `ObserveDecider`、单快照 `StoreTokenAuthenticator`、纯 `net/http` mTLS 处理器（`/api/v1/pdp/{check,batch-check,forward}`），`pdp/grpcpdp` 与 `sdk/pdpclient` 对称依赖轻量子模块 `api/gen/authzv1`。
- **清晰存储与协调端口（`store/`、`coord/`）**：12 个高内聚存储端口、增强型 `TableOptions`（尾 `_` 自动补齐、`NoPrefix`、PostgreSQL `Schema`）、无锁 CoW `store/memory`、Watch 同步 O(1) 热点索引与精细键集合 CAS 的 `store/kv`（`kv.Open` / `kv.ValidatePrefix`）、零具体 SQL 驱动依赖的 `store/gorm`（PostgreSQL / MySQL / MariaDB / TiDB / SQLite）、支持 `UniversalClient` 与 Pub/Sub 的 `coord/redis`，以及 `store/storetest` 与 `coord/coordtest` 一致性测试套件。
- **纯 `net/http` 中间件与路由（`httpapi/`）**：`Authenticate`（存储故障返回 503，凭据无效返回 401）、`RequirePermission`、`RequireAny`、`CSRF` / `NewCSRF`（协议一致同源校验 + `AllowedOrigins` + 双重提交 Token）、`StepUp` 以及可直接挂载的 `/auth/*` 身份端点。

## 模块结构

| 模块 | Import Path | 用途 |
| --- | --- | --- |
| 根模块 | `github.com/fastabc/fastiam` | 零第三方依赖 IAM 核心、`authkit`、`coord`、`store/{memory,kv,storetest}`、`scope`、`policy`、`iam`、`audit`、`pdp`、`httpapi` |
| Authz 协议 | `github.com/fastabc/fastiam/api/gen/authzv1` | Protobuf 与 gRPC 线协议桩代码，供 `pdp/grpcpdp` 与 `sdk/pdpclient` 对称依赖 |
| Argon2id | `github.com/fastabc/fastiam/hasher/argon2` | PHC `$argon2id$v=19$...` 密码哈希实现 |
| GORM 存储 | `github.com/fastabc/fastiam/store/gorm` | 零具体 SQL 驱动依赖的 18 表 SQL 存储，支持 `TableOptions` 与多方言迁移 |
| Redis 协调 | `github.com/fastabc/fastiam/coord/redis` | 分布式 `EphemeralStore`、Lua 原子 `Limiter` 与 Pub/Sub `RevisionBroadcaster`（支持 `UniversalClient`） |
| PDP 客户端 | `github.com/fastabc/fastiam/sdk/pdpclient` | 零服务端依赖 HTTP/gRPC mTLS 客户端与三态 `Guard`（`ModeLocal` / `ModeShadow` / `ModeEnforce`） |
| gRPC PDP | `github.com/fastabc/fastiam/pdp/grpcpdp` | 基于 TLS 1.3 mTLS SPIFFE 的 gRPC PDP 服务端（零 `sdk/pdpclient` 依赖） |

## 快速开始

### 单 Realm 模式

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
	rt, err := fastiam.NewSingleRealm(memory.New(), fastiam.SingleRealmConfig{
		SigningSecret: secret,
		ScopeKinds:    []string{"tenant"},
		Hasher:        password.DefaultHasher(),
	})
	if err != nil {
		log.Fatal(err)
	}
	defer rt.Close()
}
```

### 多 Realm 模式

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
		// 可选注入 ScopeSchema、AnchorGuard、RealmGuard、
		// SessionBinding、ClientGrants、ScopeFromContext、Tracer、Coord。
	})
	if err != nil {
		log.Fatal(err)
	}
	defer rt.Close()
}
```

## 存储前缀与命名空间隔离

### SQL（`store/gorm`）

`store/gorm` 不绑定任何具体 SQL 驱动；宿主自行传入 GORM Dialector，并通过 `store.TableOptions` 配置表隔离模式：

```go
// 1. 表前缀模式（自动补齐尾下划线："app_auth" -> "app_auth_realms"）
st, err := gormstore.New(db, gormstore.Options{
	Dialect: "postgres",
	Tables:  store.TableOptions{Prefix: "app_auth"},
})

// 2. PostgreSQL 独立 Schema 无前缀模式（"iam"."realms"，迁移时自动 CREATE SCHEMA IF NOT EXISTS）
st, err = gormstore.New(db, gormstore.Options{
	Dialect: "postgres",
	Tables:  store.TableOptions{Schema: "iam", NoPrefix: true},
})
```

在不支持独立 SQL Schema 的方言（SQLite、MySQL、MariaDB、TiDB）上指定非空 `Schema` 会显式 Fail-Closed 返回 `domain.ErrInvalid`。迁移记录表统一命名为 `_<prefix>migrations`，升级时自动探测并兼容承接旧库中的 `_<prefix>iam_migrations`。

### KV（`store/kv`）

使用 `kv.Open`（内置 `kv.ValidatePrefix` 强校验）可在同一 KV 集群中安全挂载多个隔离或嵌套分类前缀（如 `"prod/app-a/iam/"` 与 `"prod/app-a/"`）且并发写入零冲突：

```go
st, err := kv.Open(kv.NewMemoryBackend(), kv.WithPrefix("prod/app/iam"))
```

自定义 `kv.Backend` 仅需实现精简后的 5 个接口方法（`Get`、`List`、`CommitCAS`、`Watch`、`Close`）。`CommitCAS(ctx, prefix, expected, changes)` 仅比对 `expected` 中声明的键版本，原子提交变更（`nil` 表示删除），拒绝越界写入，并在版本冲突时返回 `domain.ErrConflict`。热点会话/凭证查询及审计/登录事件追加均为 O(1) 直读写，不再触发全库反序列化。

## 安全不变量

- **自助操作与 CSRF**：`/auth` 下的自助写操作严格要求活跃人类会话（校验过期、`IdleTimeoutSeconds` 与会话绑定）；`GET /auth/me` 接受支持的其他认证凭据。HTTPS 下严格读取 `__Host-` Cookie 且绝不回退；Cookie 鉴权写请求强制校验协议一致的同源策略或 `AllowedOrigins` / 双重提交 CSRF Token。
- **Realm 硬隔离**：Token 按 Realm 与凭据类型进行 HMAC 域隔离（`iam_*` 前缀）；所有存储读写无条件按 `realm_id` 过滤；PDP 强制校验 `client.RealmID != "" && principal.RealmID == client.RealmID`。
- **即时撤销**：账号禁用/锁定/过期状态绝不跨请求缓存；策略写事务单调递增 `PolicyVersion` 并经 `coord.RevisionBroadcaster` 向集群广播失效。
- **防重放与防 TOCTOU**：TOTP 在 90 秒 ±1 步长窗口内经原子限流键去重；登录与密码重哈希均在 `LockAccountForLogin` 锁内双重校验账号状态与密码哈希。
- **Fail-Closed PDP**：任何错误、超时、版本落后（`revision < AtLeastRevision`）、证书无效或伪造头部一律拒绝放行。

## 开发与发布

```bash
make check-zero-deps
make check-no-reverse-deps
make check-contracts
make check-release-manifests
make vet-all
make test-all
make test-release-dryrun
```

破坏性变更与升级指引见 [CHANGELOG.md](./CHANGELOG.md)，多模块发布顺序与校验流程见 [docs/releasing.zh.md](./docs/releasing.zh.md)。

## 许可证

[MIT](./LICENSE)
