# FastIAM 发版流程

FastIAM 有 8 个可发布的 Go 模块；内部集成测试模块不打标签。
只读清单校验、独立候选/公开消费者验证、API 兼容性检查及发版预览统一通过
`fastrelease` 与 [tools/release-policy.json](../tools/release-policy.json)
执行（参见 [tools/README.md](../tools/README.md)）。门禁使用 **FastRelease v0.1.5**。两份 CI 工作流都用完整提交 SHA 锁定安装器 Action，并独立固定对应平台归档的 SHA-256。本地把该版本加入 `PATH`，或给 Make 传 `FASTRELEASE=/绝对路径/fastrelease`。

## 1. 候选验收

Go 1.27.5 跑全量原生矩阵，再按模块声明的精确最低版本复验。所有可编译的已发布依赖组合
及全部源码组合都须验收。仅 v0.3.7 第一阶段的 `authkit/geo`（新 Geo 字段与前缀构造器）
和 `store/gorm`（新分页契约）已确认无法与旧 v0.3.5 root 组合编译，因此必须通过
完整源码 vet/race；其余模块仍执行两路验收。拒绝混合或含 replace 的 SDK 集合。
第二阶段卫星统一引用真实 v0.3.7 后，所有模块无例外地执行独立 pin 和源码两路测试。
两阶段清单均须 tidy，并保留 FastRelease 对全部 8 个 SDK 的独立候选验证。
SQL 和 Redis 测试需要一次性实例，缺少环境变量时对应套件会跳过。按
[CI](../.github/workflows/ci.yml) 的 `integration-backends` 作业逐项核验具名用例。
gRPC 授权回归还必须在源码组合、第二阶段真实 pin、以及公开归档的独立验收中实际执行；
缺失或跳过具名用例不算通过。

```sh
make GOPROXY=direct test-native check tools-check GO=/path/to/go1.27.5
make GOPROXY=direct test-native MATCH_GO=1 GO=/path/to/go1.25.0
make GOPROXY=direct test-native MATCH_GO=1 GO=/path/to/go1.26.0
make fastrelease-check fastrelease-plan fastrelease-status fastrelease-stage-check
```

FastRelease 读取已提交的源码。最后一次修改完成后，需在签名候选提交上重跑发版门禁，
并核对同一 SHA 的 CI。先确认根模块依赖已发布的 FastKit v0.3.7。第一批仅对根和协议模块
执行严格检查。六个依赖模块须保留真实的 v0.3.5 引用，直到各自的 v0.3.7 上游发布。

```sh
make fastrelease-check RELEASE_CHECK=1 RELEASE_TARGET=. VERSION=v0.3.7
make fastrelease-check RELEASE_CHECK=1 RELEASE_TARGET=api/gen/authzv1 VERSION=v0.3.7
```

按 `make module-matrix` 输出的各 SDK 最低 Go 版本（目前为 Go 1.25.0、Go 1.26.0），先预热外部缓存再执行离线独立消费者验收。如需携带经公开 SumDB 认证的外部依赖证据，将证据文件保存在私有临时目录，并将可信 `prefetch` 报告中的 `evidence_sha256` 传给同提交、同策略、同版本、同目标、同 Go 工具链的离线 `candidate`：

```sh
set -eu
evidence_dir="$(mktemp -d)"
trap 'rm -rf "$evidence_dir"' EXIT
for floor in 1.25.0 1.26.0; do
  go_bin="/path/to/go$floor"
  export FASTRELEASE_EVIDENCE="$evidence_dir/$floor.json"
  report="$(make -s fastrelease-prefetch GO="$go_bin")"
  digest="$(printf '%s' "$report" | jq -er '.evidence_sha256')"
  make fastrelease-candidate GO="$go_bin" FASTRELEASE_EVIDENCE_SHA256="$digest"
done
unset FASTRELEASE_EVIDENCE
```

使用 Go 1.26+（CI 独立并行作业使用 Go 1.27.5 无损全量模式）执行公开 API 兼容性检查：

```sh
make fastrelease-api-check API_PREFETCH=1 FASTRELEASE_BASE_VERSION=v0.3.5 FASTRELEASE_API_VERSION=v0.3.7 FASTRELEASE_API_GO=/path/to/go1.27.5
```

**API 基线切换：** 八个标签全部发布后，v0.3.7 才是后续版本的 API 基线。使用历史根标签对应的不可变策略验证完整 v0.3.5 发布集合，本次候选新增 `authkit/geo` SDK 模块。仅接受[逐项审定的 v0.3.5 -> v0.3.7 差异](../tools/reviewed_api.py)（审定死代码与重复入口移除，不保留 `Deprecated` 垫片；保留 `policy.ResourceConstraint.Discoverable` 与 `(*kv.Store).WatchRevisions`）。门禁绑定各模块、历史提交及候选 SHA，保留 FastRelease 原始 JSON；增删未审定差异、漏测模块或工具异常均拒绝。本次不允许 `--base none`、部分目标或 `API_SKIP_PIN_ONLY=1`。GORM 审定新增 `CurrentSchemaVersion`、`VerifySchema` 和 `(*Store).VerifySchema`，供宿主自主迁移后验证。后续版本恢复 FastRelease 原生判定。

维护 CHANGELOG 唯一的 `## [vX.Y.Z]` 版本节，发版说明包含 Go 字段迁移与
[KV 写入进程切换要求](object-store.md)，另明确归并后的全新 SQL Schema v1 不兼容旧迁移历史。
应使用新数据库或未使用的命名空间；启动时必须确认 `sys_kv` 的 `meta:schema_version=1` 标记、
全部 18 张核心表、无旧迁移表（`_<prefix>migrations`、`_<prefix>iam_migrations`），不保留历史迁移账本。拒绝旧版及不一致的数据结构，不自动升级、删除或重置既有数据。
使用隔离测试库验证干净初始化与不修改数据的拒绝行为。`ApplyMigrations` 与 `AutoMigrate` 保留名称，
仅负责新 Schema 幂等初始化；宿主只有确认命名空间未被使用并且能串行初始化时才可直接执行
`SchemaStatements`。MySQL 系列 DDL 失败可能留下未标记的部分表，必须由宿主明确处理，绝不能自动重置。
FastWorkQ 的 SQL 宿主迁移与启动入口已分别调用 `AutoMigrate`、`VerifySchema`，新版本使用新库或独立命名空间。
FastMesh/FastGate 使用 KV 存储，不受这次 SQL Schema 切换影响。核对原生 Linux、macOS、Windows 测试矩阵，
确认真实后端、mTLS PDP 和 FastUI 插件对接当前源码的验证结果。
临时候选代理仅验证独立消费，不代表公开版本已可下载。

## 2. 按依赖拓扑发版

FastIAM 按模块依赖 DAG 分阶段发版（不声明 `same_commit`），因此不适用
`fastrelease prepare-checksums`，也不对历史分阶段标签集合套用候选 evidence。

1. 先发布根模块 `vX.Y.Z` 和 wire 模块 `api/gen/authzv1/vX.Y.Z`，
   两者不依赖同仓其他模块，分别校验目标。
2. 确认上游版本真实可下载后，更新依赖模块 go.mod，使用实际版本执行 tidy。
   发布 SDK 的清单不允许本地 replace；内部测试专用 fixture 保留其有意设置的
   本地替换。重新验收并签名提交。
3. 再发布 `hasher/argon2`、`coord/redis`、`store/gorm`、`authkit/geo`、
   `sdk/pdpclient` 与 `pdp/grpcpdp` 的目录前缀标签。
   实际模块清单、依赖闭包及分批顺序以 `fastrelease plan` 为准。

根标签发布前一次性冻结中英文 README、CHANGELOG、发版说明和候选版本默认值；
在该候选提交上验收根与 wire。发布后，才更新卫星模块所需的上游版本及校验和，
通过公开 Go Proxy/SumDB 与直连源码验证实际已发布归档。临时候选归档的校验和
不能写入提交。准备卫星模块时保持根归档不变，严禁重打根标签。

v0.3.7 原生计划按两个依赖层分三批推送（2+3+3）：

1. 根 + wire（`api/gen/authzv1`）。
2. `authkit/geo`、`coord/redis`、`hasher/argon2`。
3. `pdp/grpcpdp`、`sdk/pdpclient`、`store/gorm`。

第二、三批同属一个依赖层、同一提交；每批最多三个标签，并须等对应冻结候选与 CI 验收通过后才推送。

因此标签落在两个签名提交上。第一个提交包含全部源码、文档及根/协议模块清单，卫星模块仍引用
v0.3.5，只打 `v0.3.7` 与 `api/gen/authzv1/v0.3.7`。两者公开可用后，第二个提交只修改六个卫星模块的
清单，改为引用已发布的 FastIAM v0.3.7 上游（FastKit 已锁定 v0.3.7）并写入真实校验和。第二、三批标签打在第二个提交上。

以根模块为例，执行严格检查和只读状态预览：

```sh
make fastrelease-check RELEASE_CHECK=1 RELEASE_TARGET=. VERSION=v0.3.7
fastrelease status --repo . --policy-path tools/release-policy.json \
  --version v0.3.7 --target . --remote-readback
```

如果 Git 将 GitHub 地址重写为本机 SSH 别名，预览时增加 `--ssh-config "$HOME/.ssh/config"`。
签名校验传入 `--allowed-signers "$(git config --path --get gpg.ssh.allowedSignersFile)"`
及 `--principal "$SIGNING_PRINCIPAL"`，其中变量使用预期签名人身份。即使命令返回零，
也须核对 JSON 中的仓库身份、签名和远端状态。`remote_state: unknown` 不能作为标签不存在的证据。

若未配置远端，先经授权确认远端。检查候选提交、签名、现有引用与 CI 证据。
只有明确授权才创建签名 annotated tag、推送。公开标签不可覆盖。
每次推送最多 3 个标签：GitHub 不会为一次超过 3 个标签的推送触发工作流。
若未触发，使用 **Verify SDK Tags** 工作流手动输入现有版本（只读 `workflow_dispatch`）；
不得删除或移动公开标签来重触发 CI。发布后验证真实独立消费者：

```sh
make fastrelease-verify RELEASE_TARGET=. VERSION=v0.3.7 GO=/path/to/go1.25.0
```

子模块将目标 `.` 替换为相应目录，工具链使用该标签声明的 Go 最低版本。全部标签存在后，执行
`make fastrelease-check PUBLISHED=1 VERSION=v0.3.7`，再分别使用 Go 1.25.0 和 1.26.0 运行
`make fastrelease-verify VERSION=v0.3.7 GO=/path/to/go<floor>`，按工具链覆盖所有 SDK，
逐个验证准确的标签依赖闭包、祖先关系、标签内测试 fixture、公开代理独立消费及直连源码校验和一致性。

对于 `v0.2.0` 这类早于策略文件的旧标签，在已审核的检出版本中执行上述两条 Make 命令时增加 `FASTRELEASE_POLICY_REF=HEAD`。只借用策略，模块源码与独立消费者 fixture 仍来自原标签。手动运行 **Verify SDK Tags** 时，仅在旧标签缺少策略文件时才这样处理，不需要重打旧标签。

**Verify SDK Tags** 工作流会在标签推送（`v*`、`**/v*`）时自动执行单标签校验，
并支持手动按版本号执行全量 `fastrelease` 复验。该工作流先在无 Go 工具链作业中完成清单检查、远端回读与各标签精确 Go 基线发现，再按 Go 基线以 `cache: false` 独立验证公开消费者。标签对应源代码提交的原生矩阵和集成测试证据仍必须具备。
任何门禁失败即停止对应发版步骤，不能把跳过的测试当作通过。`fastrelease` 为只读工具，不自动修改引用或发布。

## 3. GitHub Release

根 SDK Release 名称为 `vX.Y.Z`（不加 SDK 后缀），说明取自 [CHANGELOG.md](../CHANGELOG.md)
中唯一的 `## [vX.Y.Z]` 节，可先通过以下只读命令预览发布元数据：

```sh
fastrelease publish --repo . --policy-path tools/release-policy.json \
  --version v0.3.7 --release-title v0.3.7 --remote-readback
```

只有全部目标标签、真实消费者及准确标签 CI 均验证通过后，再创建 Release。
FastIAM 无独立 CLI 发版产物。
