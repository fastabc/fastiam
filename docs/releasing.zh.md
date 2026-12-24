# FastIAM 发版流程

FastIAM 有 7 个可发布的 Go 模块；内部集成测试模块不打标签。
统一使用 [维护工具](../tools/README.md)，不再维护旧脚本。

## 1. 候选验收

```sh
make test-tools test-all check-contracts check-release-manifests
make test-release-dryrun VERSION=v0.2.0
python3 -B tools/iam.py modules --role sdk --version v0.2.0
python3 -B tools/iam.py release v0.2.0 --dry-run
```

冻结签名候选提交，维护 CHANGELOG 唯一的 `## [vX.Y.Z]` 版本节。
通过原生系统和 Go 版本矩阵，并确认 PostgreSQL、MySQL、Redis 真实集成测试。
临时候选代理仅验证独立消费，不代表公开版本已可下载。

## 2. 按依赖拓扑发版

1. 先发布根模块 `vX.Y.Z` 和 wire 模块 `api/gen/authzv1/vX.Y.Z`，
   两者不依赖同仓其他模块，分别校验目标。
2. 确认上游版本真实可下载后，更新依赖模块 go.mod，删除本地 replace，
   使用实际版本执行 tidy，重新验收并签名提交。
3. 再发布 `hasher/argon2`、`coord/redis`、`store/gorm`、
   `sdk/pdpclient` 与 `pdp/grpcpdp` 的目录前缀标签。
   实际模块清单及依赖闭包以工具扫描结果为准。

以根模块为例，执行严格检查和只读预览：

```sh
python3 -B tools/iam.py check --target . --strict --version v0.2.0
python3 -B tools/iam.py release v0.2.0 --dry-run --target . --ref HEAD --remote origin
```

若未配置远端，先经授权确认远端。检查候选提交、签名、现有引用与 CI 证据。
只有明确授权才创建签名 annotated tag、推送。公开标签不可覆盖。
每次推送最多 3 个标签：GitHub 不会为一次超过 3 个标签的推送触发工作流。
若未触发，使用 **Verify SDK Tags** 工作流手动输入现有版本（只读 `workflow_dispatch`）；
不得删除或移动公开标签来重触发 CI。发布后验证真实独立消费者：

```sh
python3 -B tools/iam.py candidate --target . --version v0.2.0 --published
```

子模块将目标 `.` 替换为相应目录。全部标签存在后，执行
`candidate --target all --version v0.2.0 --published`，按根版本标签枚举 SDK，
逐个验证准确的标签依赖闭包、标签内测试 fixture、公开代理独立消费及直连源码校验和一致性；
这也是手动工作流执行的门禁。标签对应源代码提交的原生矩阵和集成测试证据仍必须具备。
任何门禁失败即停止对应发版步骤，
不能把跳过的测试当作通过。发布预览工具只读，不自动修改引用。

## 3. GitHub Release

根 SDK Release 名称为 `vX.Y.Z (SDK)`，从 CHANGELOG 提取正式说明：

```sh
python3 -B tools/iam.py release-notes v0.2.0
```

只有全部目标标签、真实消费者及准确标签 CI 均验证通过后，再创建 Release。
FastIAM 无独立 CLI 发版产物。
