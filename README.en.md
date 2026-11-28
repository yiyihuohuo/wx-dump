# wx-dump

WeChat Mini Program package parser, decompiler, remote downloader, and DevTools project repair tool. It supports multi-account storage, account status/select/delete, account keepalive renewal, UAL expiry tracking, and runs as a local sidecar for [WMPFWorkbench](https://github.com/yiyihuohuo/WMPFWorkbench-go).

Related repositories:

- [WMPFWorkbench](https://github.com/yiyihuohuo/WMPFWorkbench-go)
- [wx-dump](https://github.com/yiyihuohuo/wx-dump)

## Relationship to the original project

This repository is a modified version of **wxapkg-dump**:

- Original URL: https://github.com/RYF5584/wxapkg-dump
- Original repository status: **unavailable (GitHub 404)**
- Original license: MIT

The original URL is retained for attribution and MIT compliance. This is not the official repository and is not maintained by the original author.

## Additions

### Multi-account storage

- `accounts/<openid>.json` account records;
- `account.json` remains the current-account mirror;
- list, status, select, and delete operations.

Endpoints:

```text
GET    /api/ilink/accounts
POST   /api/ilink/account/select
POST   /api/ilink/account/keepalive
DELETE /api/ilink/account/{openid}
```

### Keepalive and expiry tracking

- real account keepalive renewal;
- periodic keepalive timer;
- UAL expiry tracking;
- batch keepalive with per-account status.

### WMPFWorkbench integration

- runs as a local HTTP sidecar;
- supports the workbench through `wx-dump serve`;
- keeps the CLI, HTTP API, and MCP entry points.

## Build

```bash
cargo build --release -p wx-dump-cli
```

## Scope

For learning, security research, and authorized mini-program analysis only. This repository contains source code only: no accounts, tokens, cookies, runtime data, local paths, or build artifacts.

## License

MIT. Original copyright and license text remain in `LICENSE`; attribution is also recorded in `NOTICE`.
