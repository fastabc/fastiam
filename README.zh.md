# FastIAM

[English](README.md) | 中文

[![Go Reference](https://pkg.go.dev/badge/github.com/fastabc/fastiam.svg)](https://pkg.go.dev/github.com/fastabc/fastiam)
[![CI](https://github.com/fastabc/fastiam/actions/workflows/ci.yml/badge.svg)](https://github.com/fastabc/fastiam/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/fastabc/fastiam)](https://github.com/fastabc/fastiam/releases)

**面向 Go 应用的嵌入式身份认证与权限管理基座。**

FastIAM 提供身份认证、Realm 隔离、RBAC + ABAC 权限策略和统一授权决策，
无需强制部署一套独立 IAM 服务。要求 Go 1.25.0+，核心仅依赖标准库及
[FastKit](https://github.com/fastabc/fastkit)；SQL、Redis、Argon2id、gRPC
通过独立可选模块接入。

## 核心能力

| 能力 | 用途 |
| --- | --- |
| 身份与认证 | 账户、密码登录、会话、MFA、访问令牌、服务凭据、邀请及第三方 OAuth/OIDC 登录 |
| Realm 与 Scope | 独立身份域、宿主定义的多级资源作用域 |
| 权限策略 | 角色、授权绑定、权限、条件策略及一致的策略版本；异常时默认拒绝 |
| 授权决策（PDP） | 进程内授权或提供 HTTP/gRPC 决策服务 |
| 存储与协调 | 内存、KV 或 SQL 存储，支持进程内、对象存储或 Redis 协调 |
| 管理界面集成 | 可挂载的 `net/http` 身份接口、中间件、审计和可选 [FastUI](https://github.com/fastabc/fastui) IAM 插件 |

FastIAM 是可嵌入的库，而非完整的独立后台应用。业务资源、权限注册、
路由、部署与界面由宿主负责。支持第三方 OAuth/OIDC 登录及内嵌 OAuth
授权服务；后者并非完整的 OpenID Provider。

## 身份与权限模型

| 概念 | 职责 |
| --- | --- |
| Realm（身份域） | 隔离一套身份体系下的账户、凭据、用户组与策略 |
| Scope（作用域） | 表示 Realm 内的业务容器，例如租户、项目 |
| Permission（权限） | 描述业务能力，例如 `content:article.read` |
| Role（角色） | 可复用的权限规则，可附加作用域与条件约束 |
| Binding（绑定） | 将角色分配给特定作用域内的账户或用户组 |
| Resource（资源） | 标识容器下的业务对象，无需为每个对象新增 IAM 数据行 |

例如，内部员工和外部客户可使用不同 Realm，在指定项目中为内容编辑者
分配角色。Binding 决定权限的生效范围，可继承绑定还覆盖符合条件的
下级作用域。多级业务结构使用类型化 Scope Schema；权限注册表为后端
鉴权与管理界面的权限树提供一致的权限词汇。业务对象、资源关系及具体
数据仍由宿主维护。

## 快速接入

FastIAM v0.3.7 依赖 FastKit v0.3.7。根 SDK 和 GORM 最低需要 Go 1.25.0；
协议、Redis、Argon2、gRPC 服务端、PDP 客户端和 Geo 模块最低需要 Go 1.26.0。

```sh
go get github.com/fastabc/fastiam@v0.3.7
```

可选模块独立安装并使用相同版本，例如
`go get github.com/fastabc/fastiam/store/gorm@v0.3.7` 或
`go get github.com/fastabc/fastiam/authkit/geo@v0.3.7`。
各 SDK 标签按依赖顺序分阶段发布，请先核对对应模块的
[公开标签](https://github.com/fastabc/fastiam/tags)。

**从 v0.3.5 升级：** `v0.3.7` 建立全新 API 基线（不保留 `Deprecated` 垫片）。
请将 `domain.Page`/`domain.NewPage` 替换为 `fastkit/pagex`，
`domain.NormalizeIP` 替换为 `fastkit/netx.ParseRemoteAddr`，
`middleware.NormalizeAuthority` 替换为 `fastkit/netx.ParseAuthority`，
`middleware.CSRF` 替换为 `middleware.NewCSRF`。完整移除清单与
`authkit/geo` / `bbolt` 支持见 [v0.3.7 更新记录](CHANGELOG.md#v037)。

### 单 Realm 接入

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

    // 将 mux 接入宿主的 HTTP 服务。
    _ = mux
}
```

示例创建临时内存运行时并挂载身份接口，不初始化业务账户，也不监听端口。
生产环境应注入稳定的密钥和持久化存储，配置 TLS 与可信代理边界，
按业务要求初始化账户、作用域和权限。

若应用需要多套独立身份体系，使用
`fastiam.NewMultiRealm(store, fastiam.MultiRealmConfig{...})`，
由宿主在可信认证边界选择 Realm；不要把租户 ID 或 Scope 隐式当作 Realm。

### 宿主业务鉴权

装配运行时时注册业务权限。请求进入后先认证，再根据可信业务数据解析
目标 Scope，通过 `Runtime.Check` 或 `RequirePermission` 中间件鉴权。
需要附加资源属性和条件上下文时使用 `Runtime.Evaluate`。
鉴权失败与明确拒绝均不可执行受保护的操作；前端菜单隐藏不能替代后端鉴权。

宿主可导入 `github.com/fastabc/fastiam/httpapi/admin` 并挂载原生管理处理器。默认只管理系统域。
每个请求在同一权威快照或写事务里重新检查凭据与操作权限。

```go
management, err := admin.NewHandler(admin.Config{Runtime: rt})
if err != nil {
    log.Fatal(err)
}
mux.Handle("/api/v1/", http.StripPrefix("/api/v1", management))
```

[管理面 OpenAPI](api/openapi/v1/admin.json) 列出账户、组、授权、审计、会话吊销等操作。
身份与管理处理器都可配置 `GeoLookup` 回调，为会话补充地理位置。管理端也会为登录和审计事件补充位置。
登录记录的文本搜索可能逐条查询整个目标域的记录，建议使用本地查询。
用 `management.Operations()` 可查询当前功能开关与 Realm 模式下实际挂载的操作，路径相对挂载点。
列出操作不代表当前用户有权调用；标记为写操作也不代表本副本有写权限。
单系统域的宿主完成认证后，可调用 `management.SelfDisplayPermissions(ctx)`，获取当前用户可展示的已挂载权限码；
它在同一权威快照中重新验证原始凭据及策略。展示结果不替代请求鉴权、Step-Up 或 HA 写入门禁。
浏览器使用 HTTPS 时，身份处理器可设置 `CookieOnly: true`，防止会话令牌出现在 JSON。
资料和密码更新须显式启用；需要邀请注册时，把 `management.Invitations()` 传给身份处理器。
Realm 选择器不是授权凭据。自定义 `HostSecurity` 时必须同时处理认证和 CSRF；
仅有账号 ID 或请求头不能代替认证。

## 架构

```text
宿主应用
  ├─ HTTP 身份接口 / 中间件 / FastUI 适配器
  ├─ IAM 运行时：身份、会话、Realm、邀请、审计
  ├─ 策略引擎：角色、Scope、条件、授权决策
  └─ 存储与协调接口
       ├─ Memory / KV / GORM
       └─ Memory / Object Store / Redis Coordinator

其它服务 → HTTP 或 gRPC PDP → 策略引擎
```

运行时公开 `Identity`、`Realms`、`Scopes`、`Policy`、`Audit`、
`Invitations`、`OIDC`、`PDP` 服务，便于宿主组装管理 API。
`Runtime.Close` 先停止版本同步，再调用 `Store.Close`。宿主另行关闭注入的协调器和借给适配器的后端。

### 可选 Go 模块

导入路径均以 `github.com/fastabc/fastiam` 为前缀。

| 模块 | 职责 |
| --- | --- |
| 根模块 | IAM、策略、认证基础、Memory/KV、`coord/objstorecoord`、HTTP 接口 |
| `api/gen/authzv1` | Protobuf 与 gRPC 共享契约 |
| `hasher/argon2` | Argon2id 密码哈希 |
| `store/gorm` | SQL 存储，不绑定具体数据库驱动 |
| `coord/redis` | 分布式临时状态、限流和策略版本通知 |
| `pdp/grpcpdp` | gRPC 授权决策服务端 |
| `sdk/pdpclient` | HTTP/gRPC 远端决策客户端及 Guard |

客户端共享生成的协议类型，但不引入 IAM 服务端。当前源码只复用 FastKit 的
`httpx` 和 `jsonx` 处理 Bearer 凭据与有大小上限的 JSON 解码，无需任何
FastKit 可选子模块。具体依赖版本见 [SDK 模块清单](sdk/pdpclient/go.mod)。

### 认证与服务间授权

IAM 运行时负责密码认证、TOTP、会话生命周期、个人访问令牌与机器凭据。
身份服务支持第三方 OAuth/OIDC 与 LDAP 认证；内嵌 OAuth 授权服务支持
授权码（PKCE）与客户端凭据流程，不包含 ID Token 签发等完整 OIDC
Provider 功能。

授权可以完全在进程内完成。分布式应用可选 PDP，通过经过认证的
HTTP/gRPC 传输提供远端策略决策。客户端 Guard 支持 local、shadow、
enforce 三种模式：shadow 保持本地授权为准，同时观测远端结果；
enforce 在不能取得远端授权决策时默认拒绝。

## 存储选择

- **Memory**：本地开发、临时测试。
- **KV**：由宿主提供 `kv.Backend`，通过 `kv.Open` 校验并隔离命名空间，
  所有读取均校验权威状态（`ObjectStoreBackend` 缓存命中时通过 `KeysOnly: true` 跳过负载拷贝与解密）。
  认证关键读取、快照、事务及策略版本围栏均不依赖异步镜像判定权限。提交原子校验受影响键、命名空间事务代际及适用的策略版本。事务代际使独立 Store 实例的写入严格隔离，普通写入不提升策略版本。分布式
  Backend 必须提供权威读取、一致的 List 快照及原子键集 CAS；仅凭 Watch
  通知不能判定当前授权。
- **FastKit 对象存储**：显式指定物理命名空间[接入内存、文件、bbolt 或 etcd](docs/object-store.md)。共享持久化并不代表不同副本共享一次性证明。
- **SQL**：由宿主注入 GORM 数据库驱动，通过 `gormstore.New` 初始化。
  可用 `store.TableOptions` 配置表前缀或 PostgreSQL Schema。
  宿主独立管理迁移时，设置 `Options.AutoMigrate: false`，并在启动服务前
  调用 `st.VerifySchema(ctx)`。FastIAM v0.3.7 使用归并后的全新 SQL
  Schema v1（`gormstore.CurrentSchemaVersion == 1`）。校验只读取对应
  命名空间 `sys_kv` 表的 `meta:schema_version=1` 标记，确认全部 18 张核心表存在、
  不存在旧迁移表；不执行 DDL，也不逐项检查物理列和索引。
  必须使用新数据库或明确未使用的表命名空间；旧版本已初始化的数据库不自动迁移、
  不自动重置，原有数据须单独妥善保留和处理。
  多实例部署可选 SQL 持久化及 Redis 协调。

项目包含 PostgreSQL、MySQL、SQLite 和 Redis 真实一致性测试；
SQL 适配器也支持 MariaDB、TiDB 方言，实际部署仍需对应环境验收。

多实例服务建议使用共享持久化存储，配合 `coord/objstorecoord` 或 Redis 协调一次性状态、限流和
策略版本更新。Redis 支持 Standalone、Sentinel 与 Cluster，不替代 IAM
的权威数据存储。各实例应配置稳定可信的签名密钥，以及一致的 Realm
和业务权限定义。

部署前明确数据库连接与协调客户端的生命周期归属，设置存储命名空间，
由宿主安排数据库迁移。PostgreSQL 可使用独立 Schema，其它 SQL 方言
采用表前缀。按实际业务需要选择模块，不要求引入全部可选依赖。

第三方登录参见 [OAuth/OIDC 服务商](docs/oauth-providers.md)，接口契约
参见 [OpenAPI](api/openapi/v1/)。FastUI 插件在独立仓库维护，
原生身份接口提供凭据类型和可选的人类会话 MFA 状态。

## 开发与发版

```sh
make test-native check GO=/path/to/go1.27.5
# 通过 fastrelease v0.1.5 执行离线只读发版门禁（需安装 fastrelease，不创建标签或发布）
make release-check GO=/path/to/go1.25.0
make release-check GO=/path/to/go1.26.0
```

详见 [维护工具](tools/README.md)、[发版流程](docs/releasing.zh.md)、
[CHANGELOG](CHANGELOG.md)。本地候选消费验收不等同于真实发版。

## 许可证

[MIT](LICENSE)
