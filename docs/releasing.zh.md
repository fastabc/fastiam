# `fastiam` 多模块发布指南

`fastiam` 从单一仓库发布 **7 个独立的 Go 模块**：

- **层级 A（不依赖仓库内其他 `fastiam` 模块）**
  1. `github.com/fastabc/fastiam`（根模块，仅依赖标准库与 `github.com/fastabc/fastkit`）
  2. `github.com/fastabc/fastiam/api/gen/authzv1`（Protobuf / gRPC 线协议模块）
- **层级 B（依赖层级 A 模块）**
  3. `github.com/fastabc/fastiam/hasher/argon2`
  4. `github.com/fastabc/fastiam/store/gorm`
  5. `github.com/fastabc/fastiam/coord/redis`
  6. `github.com/fastabc/fastiam/sdk/pdpclient`
  7. `github.com/fastabc/fastiam/pdp/grpcpdp`

内部测试专用模块（例如 `store/gorm/internal/sqlitetest`）不打 tag，不对外发布。

## 发布前预检（开发态）

在正式打标前执行全量门禁与离线外部消费者预演：

```bash
export GOWORK=off GOPROXY=direct GOPRIVATE=github.com/fastabc/*
make check-zero-deps check-no-reverse-deps check-contracts check-release-manifests vet-all test-all
./scripts/test-release-dryrun.sh
```

`./scripts/test-release-dryrun.sh` 会自动剥离所有本地 `replace` 指令并将 7 个可发布模块打包到本地 `file://` GOPROXY，验证全新外部消费者可完整通过 `go mod tidy`、`go mod verify` 与 `go test -mod=readonly -race .`。

## 两阶段打标顺序

由于层级 B 子模块在发布态不得保留 `replace => ../..`，须按依赖拓扑分两步发布：

### 步骤 A：发布层级 A

1. 确认根 `go.mod` 与 `api/gen/authzv1/go.mod` 不包含 `replace`、`exclude` 或 `v0.0.0` 占位版本。
2. 创建签名提交（`git commit -S`）并打标：
   - `vX.Y.Z`
   - `api/gen/authzv1/vX.Y.Z`
3. 推送提交与层级 A 标签，确保模块解析可拉取 `vX.Y.Z`。

### 步骤 B：锁定并发布层级 B

1. 依次更新 5 个层级 B 子模块的 `go.mod`（`hasher/argon2`、`store/gorm`、`coord/redis`、`sdk/pdpclient`、`pdp/grpcpdp`）：
   - 移除本地 `replace => ../..` 指令；
   - 将内部 `github.com/fastabc/fastiam` 与 `github.com/fastabc/fastiam/api/gen/authzv1` 精确锁定到 `vX.Y.Z`；
   - 执行 `go -C <mod> mod tidy`。
2. 执行严格发布态清单门禁：
   ```bash
   RELEASE_CHECK=1 ./scripts/check-release-manifests.sh
   ```
3. 执行 `make vet-all test-all` 与 `./scripts/test-release-dryrun.sh`。
4. 创建签名提交（`git commit -S`）并打标全部 5 个层级 B 子模块：
   - `hasher/argon2/vX.Y.Z`
   - `store/gorm/vX.Y.Z`
   - `coord/redis/vX.Y.Z`
   - `sdk/pdpclient/vX.Y.Z`
   - `pdp/grpcpdp/vX.Y.Z`
5. 推送前使用 `git show -s --format=raw HEAD` 核验 SSH 签名头。
