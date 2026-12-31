# FastIAM v0.4.0 发版

本批次八个 SDK 统一目标 v0.4.0、最低 Go 1.26.0，上游 FastKit v0.4.0
已发布。三个内部集成测试模块不打 tag。使用 FastRelease v0.1.5，
以[发布策略](../tools/release-policy.json)和[维护命令](../tools/README.md)为准。
候选验收不代表公开发布。

## 候选验收

先统一根及子模块文档、安装示例、OpenAPI、CHANGELOG 和发布次序，再冻结根 SDK。
最低 Go 1.26.0 与 Go 1.27.5 均执行原生 vet/race、实际 pin 及源码组合；
八个独立 SDK consumer、与上一完整发布批次的 API diff、FastUI IAM/auth-ui
真实契约也需验收。Redis/PostgreSQL/MySQL 使用隔离服务，跳过不算通过；
SQLite/bbolt 使用临时数据，gRPC 使用本地真实 mTLS。

```sh
make test-native check tools-check GO=/path/to/go1.27.5
make test-native MATCH_GO=1 GO=/path/to/go1.26.0
make fastrelease-check fastrelease-plan fastrelease-status fastrelease-stage-check
make fastrelease-api-check API_PREFETCH=1 FASTRELEASE_API_GO=/path/to/go1.27.5
evidence_dir="$(mktemp -d)"
trap 'rm -rf "$evidence_dir"' EXIT
export FASTRELEASE_EVIDENCE="$evidence_dir/external.json"
go_bin=/path/to/go1.26.0
report="$(make -s fastrelease-prefetch GO="$go_bin" VERSION=v0.4.0)"
digest="$(printf '%s' "$report" | jq -er '.evidence_sha256')"
make fastrelease-candidate GO="$go_bin" VERSION=v0.4.0 FASTRELEASE_EVIDENCE_SHA256="$digest"
```

根依赖只允许 FastKit；GORM 不含实际 SQL 驱动。SQL 使用 Schema v1，
由宿主负责新库或独立命名空间、只读 VerifySchema 和初始化安全；不自动重置
旧数据。[KV 写入隔离](object-store.md)及撤权、事务边界不得放松。

## 分阶段发布（需明确授权）

| 批次 | v0.4.0 标签 | 前置条件 |
| --- | --- | --- |
| 1 | `v0.4.0`、`api/gen/authzv1/v0.4.0` | FastKit 已发布，无同仓 SDK 依赖 |
| 2 | `authkit/geo/v0.4.0`、`coord/redis/v0.4.0`、`hasher/argon2/v0.4.0` | 根 SDK 已发布且真实消费通过 |
| 3 | `pdp/grpcpdp/v0.4.0`、`sdk/pdpclient/v0.4.0`、`store/gorm/v0.4.0` | 根及 wire 模块已发布且真实消费通过 |

第一批保持上一个真实发布的同仓依赖；源码组合使用临时清单。根及 wire
发布后，再只更新六个卫星模块清单和真实校验和，签名冻结第二个候选并重新
验收 CI；第二、三批使用同一提交。不得通过修改根文档/归档、伪造校验和或
本地 replace 来处理子模块发布；本仓为 staged 模式，不使用 same-commit 校验和准备。

```sh
make fastrelease-check RELEASE_CHECK=1 RELEASE_TARGET=. VERSION=v0.4.0
make fastrelease-check RELEASE_CHECK=1 RELEASE_TARGET=api/gen/authzv1 VERSION=v0.4.0
fastrelease status --repo . --policy-path tools/release-policy.json --version v0.4.0 --target . --remote-readback
```

确认精确 SHA CI、SSH 签名、可信远端与不可变 tag。每次最多推三个标签，
保证 Verify SDK Tags 触发；逐阶段验证公开 Proxy、SumDB、direct-origin
真实消费。全部完成后：

```sh
make fastrelease-check PUBLISHED=1 VERSION=v0.4.0
make fastrelease-verify VERSION=v0.4.0 GO=/path/to/go1.26.0
fastrelease publish --repo . --policy-path tools/release-policy.json --version v0.4.0 --release-title v0.4.0 --remote-readback
```

八个标签、真实消费及对应 CI 通过后，按 [CHANGELOG](../CHANGELOG.md)
创建唯一 SDK Release `v0.4.0`（不加 SDK 后缀）。历史标签保留旧策略和
真实归档，不重打 tag。本项目没有独立 CLI 制品；FastUI 单独管理。
