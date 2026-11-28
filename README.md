# wx-dump

微信小程序包解析、反编译、远程下载与 DevTools 工程修复工具。支持多账号存储、账号状态/切换/删除、账号保活续期与 UAL 过期跟踪，并作为 [WMPFWorkbench](https://github.com/yiyihuohuo/WMPFWorkbench-go) 的本地 sidecar 运行。

相关仓库：

- [WMPFWorkbench](https://github.com/yiyihuohuo/WMPFWorkbench-go)
- [wx-dump](https://github.com/yiyihuohuo/wx-dump)

## 项目关系

本仓库是 **wxapkg-dump** 的修改版本：

- 原始地址：https://github.com/RYF5584/wxapkg-dump
- 原始仓库状态：**已无法访问（GitHub 404）**
- 原始许可证：MIT

原始仓库地址保留用于来源说明和 MIT 许可归属。本仓库不是原始项目的官方仓库，也不代表原作者维护。

## 新增能力

### 多账号存储

- 支持 `accounts/<openid>.json` 多账号存储；
- 保留 `account.json` 作为当前账号镜像；
- 支持账号列表、状态、切换和删除。

新增接口：

```text
GET    /api/ilink/accounts
POST   /api/ilink/account/select
POST   /api/ilink/account/keepalive
DELETE /api/ilink/account/{openid}
```

### 账号保活与过期跟踪

- 增加真实账号保活续期接口；
- 增加定时保活；
- 增加 UAL 过期时间跟踪；
- 支持批量保活，并返回每个账号的 online/error 状态。

### WMPFWorkbench 集成

- 作为本地 HTTP sidecar 运行；
- 支持工作台通过 `wx-dump serve` 复用登录、账号状态和包导出能力；
- 保留 CLI、HTTP API 和 MCP 入口。

### 兼容性

- 保留原始项目的本地包扫描、远程下载、解密、反编译、美化和 DevTools 工程修复能力；
- 保留原有命令行接口和许可证声明。

## 构建

CLI：

```bash
cargo build --release -p wx-dump-cli
```

## 运行

```bash
wx-dump --help
wx-dump serve
```

具体 CLI、HTTP API 和架构说明见 `docs/`。

## 安全与使用边界

本项目仅用于学习、安全研究和**已获授权**的小程序分析。请遵守微信软件许可协议和当地法律，不要分析不属于你的程序。

本仓库只包含源码，不包含账号、Token、Cookie、运行数据、本机路径或编译产物。

## 许可证

MIT。原始项目版权与许可文本保留在 `LICENSE`；来源说明见本 README 和 `NOTICE`。
