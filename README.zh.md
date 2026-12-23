# fastiam

[English](./README.md) | 中文

`fastiam` 是一个独立的模块化 Go 身份与访问管理（IAM）、RBAC+ABAC 策略引擎以及 Fail-Closed 策略决策点（PDP）基础库。

根模块（`github.com/fastabc/fastiam`，Go `1.25.0+`）保持**零第三方依赖**，仅依赖 Go 标准库与 `github.com/fastabc/fastkit`。数据库驱动、Redis、Argon2id 与 gRPC 等重型依赖全部隔离在拥有独立 `go.mod` 的可选子模块中。

## 核心特性

- **双模式门面**：提供 `NewSingleRealm`（单租户开箱即用）与 `NewMultiRealm`（完整多 Realm 隔离，支持注入自定义 `ScopeSchema`、`ScopeAnchorGuard`、`RealmUpdateGuard`、`SessionBindingResolver`）。
- **Realm 与 Scope 隔离**：支持 Realm 退役 ID 保留、任意深度物化路径 Typed Scope Tree、软删除回收站及同事务锚点守卫。
- **6 步 RBAC + ABAC 策略引擎**：基于单调递增 `PolicyVersion` 的只读编译快照缓存与 singleflight 合并重建、主体倒排索引、有界 ABAC 条件 AST（深度 ≤16、节点 ≤128、畸形规则 Fail-Closed）、`ResourceConstraint` 扩展接口、通配符防提权校验、`DryRun` 影响评估与 `EvalSession` 批量鉴权。
- **认证原语（`authkit/`）**：
  - `password`：`PBKDF2Hasher`、`CompositeHasher`（多算法无重置兼容验证与可选登录重哈希）、复杂度策略以及委托 `fastkit/cryptox.TokenRing` 的 `DomainTokenPolicy`。
  - `totp`：RFC 6238 恒定时间 ±1 步长校验，返回 `matchedStep` 以配合 90 秒重放防护，并支持恢复码。
  - `oauth2`：内置常用提供商预设、OIDC Discovery、JWKS 验签（RSA/ECDSA/Ed25519）与 PKCE S256，全部外呼经由 `fastkit/netx/ssrf` 防护。
  - `ldap`：纯标准库 LDAPv3 / Active Directory BER 客户端，支持 TLS 与 StartTLS。
  - `ipfilter`：Fail-Closed 的 CIDR/IP 白名单薄壳，底层区间匹配委托 `fastkit/ruleset.IPSet`。
- **会话与账户安全流（`iam/`）**：HTTPS 下强制 `__Host-` 会话 Cookie 且严禁回退读取无前缀 Cookie、`LockAccountForLogin` 防 TOCTOU 双重校验、单次原子消费 Step-Up 凭证（`GetAndDelete`）、每 Realm 独立 OIDC IdP（PKCE S256 与 `client_credentials`）、邀请函 CAS 状态流转以及基于 `fastkit/cryptox.SecretBox` 的静态加密。
- **Fail-Closed PDP（`pdp/`）**：传输无关 `DecisionService`（`Check`、原子 `BatchCheck` 1..200、`AtLeastRevision`）、单快照 `StoreTokenAuthenticator`（避免单连接 SQLite 死锁）以及纯 `net/http` mTLS 处理器（`/api/v1/pdp/{check,batch-check,forward}`），工作负载 SPIFFE URI 仅从 TLS 1.3 `VerifiedChains` 提取。
- **清晰存储端口（`store/`）**：12 个纯 IAM 端口（`TxManager`、`RealmStore`、`ClientStore`、`IdPStore`、`DirectoryStore`、`CredentialStore`、`SessionStore`、`AuthTokenStore`、`InvitationStore`、`ScopeStore`、`PolicyStore`、`AuditStore`），支持可配置 `TableOptions{Prefix}`（默认 `"iam_"`），内置事务型 `store/memory`、版本化 `store/kv`（支持 `Watch`）与通用一致性测试套件 `store/storetest`。
- **纯 `net/http` 中间件与路由（`httpapi/`）**：`Authenticate`、`RequirePermission`、`RequireAny`、`CSRF`（`Sec-Fetch-Site` + `Origin` 或 CSRF Token）、`StepUp` 以及可直接挂载的身份认证端点。

## 模块结构

| 模块 | Import Path | 用途 |
| --- | --- | --- |
| 根模块 | `github.com/fastabc/fastiam` | 零第三方依赖 IAM 核心、`authkit`、`coord`、`store/{memory,kv,storetest}`、`scope`、`policy`、`iam`、`audit`、`pdp`、`httpapi` |
| Argon2id | `github.com/fastabc/fastiam/hasher/argon2` | PHC `$argon2id$v=19$...` 密码哈希实现 |
| GORM 存储 | `github.com/fastabc/fastiam/store/gorm` | 支持动态 `TableOptions{Prefix}` 的 18 表 SQL 存储与方言迁移 |
| Redis 协调 | `github.com/fastabc/fastiam/coord/redis` | 分布式 `EphemeralStore`、Lua 原子 `Limiter` 与 `RevisionBroadcaster` |
| PDP 客户端 | `github.com/fastabc/fastiam/sdk/pdpclient` | 零服务端依赖 HTTP/gRPC mTLS 客户端与三态 `Guard`（`ModeLocal` / `ModeShadow` / `ModeEnforce`） |
| gRPC PDP | `github.com/fastabc/fastiam/pdp/grpc` | 基于 TLS 1.3 mTLS SPIFFE 的 gRPC PDP 服务端 |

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

## 安全不变量

- **Realm 隔离**：Token 按 Realm 与凭证类型进行 HMAC 域隔离；PDP 强制校验 `client.RealmID != "" && principal.RealmID == client.RealmID`。
- **即时撤销**：账号禁用/锁定/过期状态绝不跨请求缓存；策略写事务单调递增 `PolicyVersion` 围栏。
- **HTTPS Cookie 与 CSRF 防护**：HTTPS 下严格读取 `__Host-` Cookie 且绝不回退；Cookie 鉴权写请求强制同源或 CSRF 校验。
- **防重放与防 TOCTOU**：TOTP 在 90 秒 ±1 步长窗口内经由原子限流器去重；登录签发会话前在 `LockAccountForLogin` 下双重校验账号状态与凭证哈希。
- **Fail-Closed PDP**：任何错误、超时、版本落后（`revision < AtLeastRevision`）、证书无效或伪造头部一律拒绝放行。

## 开发与验证

```bash
make check-zero-deps
make check-no-reverse-deps
make test-all
```

## 许可证

[MIT](./LICENSE)
