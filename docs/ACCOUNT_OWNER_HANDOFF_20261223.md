# 账号架构交接 · 2026-12-23

工作区 `E:\wxxcx`。这里记录本地源码和离线验证，不代表容器或桌面安装包已更新。此前的部署信息见工作区 `AGENT_HANDOFF_20261222.md`，不要将旧环境的在线结果当作本分支验收。

## 已经收口到哪里

目标是让同一个跨平台 `wx-dump` 维护账号，Linux、Windows 工作台发起操作和展示状态。当前已移除两端工作台的直接账号记录写入，工作台只显示 `pcmgr`。**还有客户端直接读取镜像，独立搜索仍有自己的请求逻辑，尚未达到全部业务只走服务 API 的目标。**

| 组件 | 路径（相对工作区） | 当前职责 |
| --- | --- | --- |
| Rust 账号存储 | `wx-dump/crates/wx-dump-remote/src/store.rs` | 记住账号、读快照、迁移、选择、删除、并发写保护 |
| Rust 服务 | `wx-dump/crates/wx-dump-server/src/{api,lib}.rs` | 公开状态和账号操作、已有登录与后台任务、原有导出服务 |
| Linux | `wmpf-lab/session/{login,dumpclient,account,catalog,runtime}` | sidecar 客户端、只读镜像适配、缓存与运行时；`cmd/wmpf-login` 是客户端，非独立登录服务 |
| Windows | `_worktrees copy/WMPF-public-109/native/internal/{dumpclient,account,core,wechat}` | 服务客户端、只读镜像适配、缓存与搜索进程；`native/services/login` 另有未提交改动，不参与本次默认构建 |
| 搜索 | `wx-search/src/main.rs` | 保留独立进程；不再接受 `--save`，不直接写回账号。当前工作区使用 `wx-dump-remote` 共享库，`Remote::account()` 只读选择，不迁移账号记录 |
| 参考项目 | `YYB-Go-Enhanced-main/internal/httpapi/app.go:937,1518` | 对照可见账号过滤、公开投影与失败处理。参考项目按用户授权过滤，工作台按渠道展示，两者不等价 |

## 数据与行为契约

- 两端与服务必须指向相同的 `WXAPKG_REMOTE_HOME`。Linux 客户端还会按 `WMPF_PROFILE/wx-dump` 或 `~/.wmpf-lab/wx-dump` 解析默认目录；独立运行各程序时不要假设平台默认路径相同。`-store` 传目录；`-account` 校验当前选择，不负责切换。旧 `-creds` 已移除。
- `account.json` 决定当前选择；`accounts/<key>.json` 保存记住的账号。身份键是渠道和有效身份，文件名会转义；文件内容会更新，不是不可变历史。配置和 UI 当前项不能覆盖磁盘选择。删除当前项只允许自动选择同渠道的下一项。无法唯一确定身份时操作失败。
- `.accounts.lock` 在读写期间串行化存储层；文件以同目录临时文件、同步和原子替换写入。`update_existing` 比较完整旧记录，避免陈旧更新覆盖新状态。各文件独立替换，**没有多文件崩溃事务**；外部直接读 JSON 的程序不持有此锁。历史重复副本按身份去重展示，不承诺磁盘已经物理去重。
- `accounts.json` 是旧列表。仅有旧布局时按更新时间选取；两种布局共存时已有镜像和已保存记录优先。公开快照和 `Store::account()` 只读账号数据。打开存储仍会创建基础目录和锁文件。`wx-dump-server` 绑定端口成功后，在启动后台任务前显式调用 `migrate_legacy_accounts()`；保存、更新、选择、删除单条、标记失效也会先迁移旧列表。服务启动迁移失败会记录警告，不阻断本地导出；不能以健康检查通过代替检查账号状态。需要迁移时先补缺失行再归档旧列表；已有 `.legacy` 备份不会被新归档覆盖。迁移遇到规范文件名与身份冲突会拒绝覆盖。列表读到坏记录报错，单条查询在镜像存在时只读镜像，不校验其他副本。
- Rust 写 schema 2，拒绝高于 2 的镜像。两个 Go 只读适配器兼容旧裸记录及显式 v1–v3，拒绝错误类型及超范围版本。Windows 现有测试里存在 v3。**Go 能读 v3 不代表 Rust 能接管它**；未做有损降级、未验证全部历史字段迁移。
- `GET /api/ilink/status` 的 `account`、`accounts`、`selectionRevision` 来自同一份快照。`account.json` 每次被替换都会产生新的 32 位十六进制 `selection_revision`，包括 A→B→A 和当前账号更新。两端缓存只接受在线、无冲突、身份非空的当前 `pcmgr` 账号及有效版本。命中和保存前复核；旧服务、无账号、版本无效或服务不可用时跳过缓存。缓存版本不是实际请求账号的证明。
- 服务已有列表、选择、单条删除、扫码与状态查询接口。`wx-dump-server/src/lib.rs` 启动已有后台任务；`wx-dump-remote/src/lib.rs` 两处后台写入走 `update_existing`。Linux 的 `login/sidecar.go`、`cmd/wmpf-login` 有手动调用；Windows 的“检查当前账号”按钮（`native/cmd/workbench-gui/frontend/dist/index.html:1358`）调用 `Backend.RefreshAccount()`（`native/cmd/workbench-gui/main.go:522`），该方法调用 `Dump.KeepAlive()` 和 `Dump.Status()`。未恢复已移除的自动保活 UI。没有照搬 YYB 第三方客户端的登录回调、会话获取或自动续期协议，也没有验证线上成功率。
- `WMPF_NO_LOGIN=1` 在 Linux 的 MCP / session 启动时关闭宿主自动使用账号；与显式自动登录、账号断言、宿主登录参数冲突时报错。这个开关不会退出工作台账号或关闭管理、搜索、导出。不能将它当成全局断网开关。

## 2026-12-23 复核：源码、打包与运行版本

**两端具备嵌入平台对应二进制的路径，核对过的现有成品仍内嵌旧版。** 本次仅核对代码、构建依赖、已有二进制与运行文件，没有重打包、替换服务或发起账号请求。

- 源码：Rust `wx-dump-cli` 提供 `wx-dump` 可执行文件。现有扫码登录成功走 `wx-dump-remote/src/lib.rs:451` 的 `save_account`，后台保活结果写入走同文件的 `update_existing`。这是对接新存储，未将登录和保活协议替换为参考项目的实现。
- Linux：`session/embed-helpers.sh:25` 收集已有的 Linux 二进制，`session/build-linux.sh:9` 打包 `wmpf-mcp` 和 `wmpf-login`；仅运行后者不会重新编译 Rust。`go list` 检出的依赖仍含 `account`、`login`、`dumpclient`。`session/runtime/runtime.go:154` 和 `session/catalog/account_provider.go:23` 仍调用本地账号读取。
- Windows：`native/build-release.ps1:42` 支持指定已构建的 Windows 二进制，也会搜索多个新旧路径，再以 `wxapkg-dump.exe` 的兼容文件名嵌入。`go list -tags production` 检出 `internal/account` 和 `internal/dumpclient`，没有 `native/services/login`。`internal/account/dumpsource.go:77` 仍读镜像，GUI 还写 `selected_account` 配置。文件名本身不能判断是否新版。
- 导出：`wx-dump-server/src/inventory.rs` 的本地单个及批量导出、`wx-dump-server/src/api.rs:826` 的远程下载路由均保留。Linux `session/export/manager.go:225`、Windows `native/internal/export/manager.go:207` 都仍调用下载客户端。4 项离线导出相关用例不等同于远程下载测试。

下表是复核时的快照。使用完整文件字节匹配确认内嵌关系，另核对 SHA-256。两份内嵌文件都早于 `d19e966`，均未发现 `selectionRevision`、`selection_revision`、`.accounts.lock` 新标记。

| 平台 | 旧组件 SHA-256 | 核对结果 |
| --- | --- | --- |
| Linux | `8ffe1e951f79f38cb25955e4c399c0f1277165521c5c548f640577f3d9712176` | `session/bundle/bin/wx-dump` 完整嵌在 `wmpf-lab/build/{wmpf-mcp,wmpf-login}`。容器 `wmpf-ui-test` 运行中的 `wmpf-mcp` 与该成品 SHA-256 相同。检查时未发现名为 `wx-dump` 或 `wxapkg-dump` 的独立进程，不能据此判断外部服务版本。 |
| Windows | `4145131416a2246a0bc4e54a62617c2626c5e97218c0cd0b7a4fa45875f42c54` | `native/internal/bundle/bin/wxapkg-dump.exe` 完整嵌在目标仓库 `dist/trim/wmpf-gui.exe`、`_中文路径验证/WMPF工作台/trim/wmpf-gui.exe` 和 `out/wmpf-gui-win-20261223-p1.exe`；中文路径下当时运行的服务映像路径对应文件哈希也相同。另一工作树的 GUI 不在本次核对范围。 |

两端当前构建脚本都依赖预先准备的二进制，未校验其源码提交。`wx-dump/target/release/wx-dump.exe` 也早于本轮重构。新版跨平台发布仍缺同一源码提交对应的两个平台成品、内嵌版本核验以及运行验收。

## 本地 Git / 回溯

分支 `refactor/dump-account-owner`，未推送。每个仓库独立，按所在仓库核对提交。不要对有其他改动的工作树做全局 reset、clean 或整目录覆盖。

| 代码 | 基线 | 本次阶段提交（从早到晚） |
| --- | --- | --- |
| `wx-dump` | `c1efb82` | `28fc7e1`、`f24f8dd`、`d19e966`、`2af4b77`、`44e8c48` |
| `wmpf-lab/session` | `285bb8b` | `82c2d19`、`ef3a012`、`f8693d3`、`ce37448`、`a6e9fd9`、`d83a727`、`d7e7fd6`、`a18b954`、`3b925c3`、`5421581` |
| `_worktrees copy/WMPF-public-109` | `5eb0116` | `422881e`、`7fff7ae`、`a14b5ff`、`0fb9574`、`6b4df93`、`6d41e66`、`53a6f78` |
| `wx-search` | `01438c0` | `ef1767d` 仅移除写回并更新帮助、测试和文档 |
| `wmpf-lab` 外层启动器 | `ad37239` | `ae9f1e0`、`97f9333` |

外层启动器单独维护 Git 元数据。运行 `git --git-dir=E:/wxxcx/_archive/account-owner-20261223/wrappers.git --work-tree=E:/wxxcx/wmpf-lab -c core.autocrlf=false log --oneline`。归档位于 `_archive/account-owner-20261223/{linux,windows}`。查看单步变动用 `git show <提交>`，需要回退时在干净的独立分支按从新到旧顺序 `git revert <提交>`。回退代码不会回退磁盘账号数据。

**构建注意**：Windows 的 `native/go.mod` 仍有他人新增的两个间接依赖，未包含在本次提交。`wx-search` 开始时 `Cargo.toml`、`Cargo.lock` 和 `src/main.rs` 就有未提交修改，包含改用本地 `wx-dump-remote`；未替其提交。为匹配新存储库，本轮在该工作区 `Cargo.lock` 的 `wx-dump-remote` 依赖列表补了 `rustix` 一行；该行依赖未提交的包更名，不在 `ef1767d` 中。独立检出 `wx-search` 的 HEAD 仍指向历史依赖，不能当作本次验证环境。集成前请审阅这三个文件并单独合并；不要丢弃已有工作。

锁文件补丁已单独存档在 `E:\wxxcx\_archive\account-owner-20261223\wx-search-rustix.patch`。在 `E:\wxxcx` 执行过以下只读反向检查，退出码 0，说明当前工作树已包含这一行。补丁本身不包括原有依赖切换，不能单独用于旧 HEAD。

```powershell
git -C wx-search apply --check --reverse ../_archive/account-owner-20261223/wx-search-rustix.patch
```

## 离线验证与复现

使用临时目录、合成账号、模拟宿主或本地包样本。未使用真实账号或运行中的小程序。以下为定向测试，非全仓测试。Cargo 的 `--offline` 禁用依赖联网，Linux 容器额外使用 `--network none`。

| 环境 | 结果 | 覆盖范围 |
| --- | --- | --- |
| Windows Rust | 28 + 5 通过 | 存储和后台写入保护；服务公开选择 1 项，导出参数、本地重建与 ZIP 下载 4 项 |
| Linux Rust 1.88 | 29 + 1 通过 | 同一组账号测试，含 Unix 文件权限；不含 Windows 单独执行的 4 项导出用例 |
| Linux Go | 10 个包通过 | 账号、客户端、登录管理、目录/搜索、启动、导出、运行时和 3 个命令包 |
| Windows Go | 6 个包及 `core` 定向用例通过 | 账号、配置、启动、搜索、导出、服务客户端及工作台相关逻辑 |
| `wx-search` | 2 项通过 | 仅离线单元测试，不代表在线搜索可用 |

Windows Rust 与独立搜索（PowerShell，使用已缓存依赖）：

```powershell
Set-Location E:\wxxcx\wx-dump
$env:WXAPKG_REMOTE_HOME = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
cargo test --offline --locked --quiet -p wx-dump-remote -p wx-dump-server --lib -- store::tests public_selection_requires a_rescan_during keepalive_skips_accounts 'api::tests::export_' 'project_zip_round_trips_into_download'
Set-Location E:\wxxcx\wx-search
cargo test --offline --locked --quiet
```

Linux Rust：本机临时离线依赖和脚本位于 `$env:TEMP\wmpf-account-ci-hXJl83\rust-check`，非仓库文件。下列等效流程可在已有 Rust 依赖缓存和镜像的机器上复建。仅挂载源码、构建清单及依赖，不需要账号目录。

```powershell
Set-Location E:\wxxcx\wx-dump
$stage = (New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString()))).FullName
cargo vendor --offline --locked "$stage/vendor"
if ($LASTEXITCODE -ne 0) { throw 'cargo vendor failed' }
$config = @('[source.crates-io]', 'replace-with = "vendored-sources"', '[source.vendored-sources]', 'directory = "/work/vendor"')
$config | Set-Content -LiteralPath "$stage/config.toml" -Encoding utf8NoBOM
$run = @(
  'set -eu', 'mkdir .cargo', 'cp /stage/config.toml .cargo/config.toml',
  'cp -r /src/crates /src/Cargo.toml /src/Cargo.lock /stage/vendor /work/',
  'cargo test --offline --locked --quiet -p wx-dump-remote -p wx-dump-server --lib -- store::tests public_selection_requires a_rescan_during keepalive_skips_accounts'
)
[IO.File]::WriteAllText("$stage/run.sh", ($run -join "`n"))
docker run --rm --pull=never --network none --read-only --tmpfs /tmp:exec,mode=1777 --tmpfs /work:exec,mode=1777,size=5g -w /work -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_BUILD_JOBS=6 -v "${stage}:/stage:ro" -v "${PWD}/crates:/src/crates:ro" -v "${PWD}/Cargo.toml:/src/Cargo.toml:ro" -v "${PWD}/Cargo.lock:/src/Cargo.lock:ro" rust:1.88-bookworm bash /stage/run.sh
```

Linux Go（Node 22、本地或已缓存 Go 1.27、`../bridge`、已缓存 Go 依赖和 Docker 镜像）。脚本在宿主交叉编译 Linux amd64，镜像 `golang:1.24-bookworm` 只负责运行测试。每个包使用全新容器，只读挂载对应测试二进制、工具清单和模拟宿主。缺少二进制或用例失败时脚本会报错。

```powershell
Set-Location E:\wxxcx\wmpf-lab\session
node scripts/test-account-offline.cjs
```

Windows Go（建议使用单独 PowerShell 会话，避免环境变量影响后续工具）：

```powershell
Set-Location 'E:\wxxcx\_worktrees copy\WMPF-public-109\native'
$env:WXAPKG_REMOTE_HOME = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
$env:GOPROXY = 'off'
$env:WXAPKG_REAL_APPDETAIL = '0'
go test -mod=readonly ./internal/account ./internal/config ./internal/launch ./internal/wechat ./internal/export ./internal/dumpclient -count=1 -skip 'Real|Live'
go test -mod=readonly ./internal/core -run 'Test(QueryAccount|LoginStatus|SearchCache|SearchScope|LegacySettings|Dump|RemoteHome|AccountKey|ProfileScope|TicketRejected|Avatar)' -count=1
```

## 未完成和未验证

1. 未部署到 Linux 工作台容器或 Windows 安装目录，未做真实账号端到端验证。原有服务导出接口和实现保留，离线用例没有覆盖线上下载。
2. 保留了 `wx-dump` 现有登录与后台保活任务。测试覆盖未到期跳过、旧快照失效、并发更新、选择不漂移及删除后不复活。没有复刻参考客户端的回调凭据提取、会话获取和自动续期协议；没有验证实际续期成功。两端已有手动调用入口；入口存在不能证明实际续期成功。
3. `PC Manager buffer request was refused (code 2)` 的根因仍未确认。账号状态、启动和搜索是不同操作；离线缓存隔离测试不能解释远端拒绝，也不能证明实际请求的账号。此前的网络代理问题应单独记录。
4. 尚有直接读取 `account.json` 的 Go 适配器和链接同一 Rust 库的搜索进程。旧镜像可能没有选择版本，此时缓存跳过；不应为了缓存命中而自动改写旧镜像。schema 3 仍需明确字段及无损兼容契约。不要手改版本号或删除原始数据。
5. 仍缺跨文件断电恢复测试和统一的双平台端到端验收。优先使用合成数据检查在每一步替换失败后重启，确保不会把已删除账号带回或使选择漂移。后续集成必须单独审阅 Windows 和搜索仓库已有的未提交变更。
