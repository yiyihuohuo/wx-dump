# 多渠道登录架构规划（wx-dump）

| 项 | 值 |
|---|---|
| 文档日期 | 2026-12-14 |
| 实施仓库 | `E:\wxxcx\wx-dump`（crate `wx-dump-remote` / `wx-dump-server` / `wx-dump-cli`） |
| 现状基线 | `cdc4e55`（含登录网关修复与构建标识） |
| 范围 | 在保留 appstore 的前提下，新增 gameassist / pcmgr / qbbrowser，并让渠道可切换、可增删 |
| 不在范围 | ldplayer（一次性票据，明确不做）；appstore 上游新变更的修复（单独处理） |

---

## 1. 目标与非目标

### 目标

- appstore 行为、接口、账号数据**完全不变**（默认渠道）。
- 新增渠道只需：**枚举加一项、规格表加一行、新建一个模块、补测试**；不碰 ilink / wxa / 下载 / 二维码轮询。
- 删除渠道只需删对应模块和枚举项，编译器会指出所有未处理的分支。
- GUI / CLI / HTTP API 通过 `product` 参数切换渠道；缺省即 appstore，旧调用方零改动。
- 账号按 `(provider, identity)` 区分，同一微信在不同渠道可以并存。

### 非目标

- 不引入 trait object、插件注册表、运行时动态加载、配置文件驱动的渠道定义。
- 不为每个渠道复制二维码创建、长轮询、ManualAuth、下载逻辑。
- 不把渠道差异塞进 `lib.rs` 的大 match。
- 不做跨渠道 token 互换（YYB 已实测 `-109`，不可行）。

---

## 2. 设计原则

1. **共享骨架，渠道只填差异**：二维码页/轮询/图片、ManualAuth、wxa、store 都是共享的；渠道只负责“怎么出码、怎么换凭据、怎么换 buffer、怎么续期”。
2. **一个渠道 = 一个模块 + 一行规格 + 一个枚举项**。渠道的全部差异集中在自己的模块里，其他文件不出现渠道名。
3. **枚举 + 集中分发，不用 trait object**：`match` 穷尽匹配，新增枚举项时编译器强制补齐所有分发点——这是最便宜的可维护性保障。
4. **凭据用“公共字段 + extra 表”，不搞每渠道一个结构体**：增加渠道通常不需要改存储结构，只在自己的模块里约定 extra 的键。
5. **旧数据只读兼容，写回升级**：schema 2 的 `account.json` / pending 会话必须能直接读；下一次保存写新结构。

---

## 3. 现状：单渠道假设在哪

| 位置 | 现在写死的内容 |
|---|---|
| `oauth.rs` `begin/poll/image` | appid、redirect、scope、`state`（32 hex = guid）、身份 cookie |
| `oauth.rs` `ClientIdentity` | guid / yybClient-id / qimei36（**仅 appstore 网关要求**） |
| `ual.rs` `exchange_code` | `pcyyb_oauth` + cookie 回填 |
| `ual.rs` `login_buffer` | `pcyyb_get_wx_login_buffer_auth` + `pc_yyb_auth` 签名 |
| `lib.rs` `finalize_login` | UAL 凭据 + 双 buffer + ManualAuth |
| `lib.rs` `keepalive_account` | UAL refresh → check_login |
| `session.rs` `Session.ual` | 只有 appstore 形状 |
| `account.rs` `Account.openid` | 账号身份只认 openid |
| `store.rs` `account_key` | 文件名按 openid |
| `server/api.rs` `login_qr` | `LoginQrBody` 存在但被忽略 |
| `cli/commands/ilink.rs` | `begin_login()` 无渠道参数 |

共享、不需要改的部分：`open.weixin.qq.com/connect/qrconnect`、`l/qrconnect` 长轮询、二维码图片、`ilink::auth::manual_auth`、`wxa`、`meta`、下载与解密。

---

## 4. 目标结构

```
crates/wx-dump-remote/src/
├─ channel/
│  ├─ mod.rs          // Channel 枚举、ChannelSpec 表、统一分发（exchange/buffer/refresh/deadline/identity）
│  ├─ appstore.rs     // 从 oauth.rs + ual.rs 迁入的 appstore 实现
│  ├─ gameassist.rs   // syzs_oauth + /v3/syzs_*
│  ├─ pcmgr.rs        // jprx.m.qq.com + cmd 20138
│  └─ qbbrowser.rs    // WXAuth protobuf + kde buffer
├─ http.rs            // 共享 agent / proxy / GET helper（从 oauth.rs 抽出）
├─ oauth.rs           // 共享：二维码页、长轮询、图片、state 生成（按 ChannelSpec）
├─ session.rs         // Session + Credentials（原 UalCredentials 扩展）
├─ account.rs         // Account + provider/identity
├─ store.rs           // 存储与迁移
├─ lib.rs             // 编排：begin_login / finalize_login / keepalive
└─ ...
```

约束：`ilink` / `wxa` / `meta` / 下载相关文件**不出现渠道名**；渠道名只出现在 `channel/`、`account.rs`、`server/api.rs` 的参数解析、`cli` 的参数定义中。

---

## 5. 核心模型

### 5.1 Channel 与规格表

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    #[default]
    Appstore,
    GameAssist,
    Pcmgr,
    Qbbrowser,
}

pub struct ChannelSpec {
    pub id: &'static str,        // "appstore"
    pub name: &'static str,      // "应用宝"
    pub appid: &'static str,
    pub redirect: &'static str,
    pub scope: &'static str,
    pub state: StateRule,
    pub identity: IdentityMode,
}

pub enum StateRule {
    Random32,            // 32 hex 随机
    Random32GuidEqState, // appstore：guid == state
    Numeric,             // gameassist：100 * rand
    Fixed(&'static str), // pcmgr："233"
}

pub enum IdentityMode {
    None,            // 不需要身份 cookie
    AppstoreCookies, // guid/yybClient-id/qimei36
}

pub fn all() -> &'static [Channel];
pub fn spec(channel: Channel) -> &'static ChannelSpec;
```

新增渠道时只改这张表 + 枚举；`/api/ilink/channels` 直接由 `all()` 生成，UI 自动出现。

### 5.2 LoginSession

```rust
pub struct LoginSession {
    pub session_id: String,
    pub login_id: Option<String>,
    pub qr_url: String,
    pub state: String,
    pub client_guid: String,   // 渠道回调/换票需要的 guid（appstore 时等于 state）
    pub product: Channel,      // serde default = appstore
    #[serde(default)]
    pub identity: ClientIdentity, // 仅 appstore 填
    pub started_at: i64,
    pub expires_in: u32,
}
```

旧 pending JSON 没有 `product`/`client_guid` → 默认 appstore、空 guid，可继续完成登录。

### 5.3 Credentials

用一个公共结构，避免每渠道一个结构体：

```rust
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Credentials {
    #[serde(default)] pub provider: Channel,
    #[serde(default)] pub openid: String,
    #[serde(default)] pub access_token: String,
    #[serde(default)] pub refresh_token: String,
    #[serde(default)] pub login_type: String,
    #[serde(default)] pub scope: String,
    #[serde(default)] pub expires_in: i64,
    #[serde(default)] pub expires_at: i64,
    #[serde(default)] pub refreshed_at: i64,
    #[serde(default)] pub cookies: Vec<(String, String)>, // appstore
    #[serde(default)] pub extra: BTreeMap<String, String>, // 渠道私有字段
}
```

约定：

| 渠道 | extra 键 |
|---|---|
| appstore | 无（cookies 用于回填） |
| gameassist | `login_type`（可放公共字段） |
| pcmgr | `account_id`、`loginkey`、`client_guid`、`unionid`、`next_renew_at` |
| qbbrowser | `user_id`、`guid`、`qbrn_cookie` |

渠道模块自己读写这些键；其他模块不解释 `extra`。

### 5.4 Session / Account

```rust
pub struct Session {
    pub provider: Channel, // default appstore
    #[serde(default, alias = "ual", skip_serializing_if = "Option::is_none")]
    pub credentials: Option<Credentials>,
    // ...原 ilink 字段不变...
}

pub struct Account {
    #[serde(default)] pub provider: Channel,
    #[serde(default)] pub identity: String, // "appstore:<openid>" / "pcmgr:123"
    // openid 保留：展示与旧接口兼容
    // ...
}
```

`alias = "ual"` 让旧文件直接反序列化，不需要手写迁移代码；写回时输出 `credentials`。

---

## 6. 渠道模块契约

每个渠道模块只实现 4 个函数（签名统一，错误复用 `Error`）：

```rust
// channel/appstore.rs
pub fn exchange(code: &str, session: &LoginSession) -> Result<Credentials>;
pub fn login_buffer(creds: &Credentials, device: &str) -> Result<String>;
pub fn refresh(creds: &mut Credentials) -> Result<()>;
pub fn deadline(creds: &Credentials) -> i64; // 到期时间；0 表示未知
```

`channel/mod.rs` 是唯一的分发点：

```rust
pub fn exchange(ch: Channel, code: &str, s: &LoginSession) -> Result<Credentials> {
    match ch {
        Channel::Appstore => appstore::exchange(code, s),
        Channel::GameAssist => gameassist::exchange(code, s),
        Channel::Pcmgr => pcmgr::exchange(code, s),
        Channel::Qbbrowser => qbbrowser::exchange(code, s),
    }
}
// login_buffer / refresh / deadline 同理
```

规则：

- 每个 `match` **不写 `_ =>` 兜底**，新增渠道时编译器逐处报错，不会漏。
- 渠道模块之外不得出现 `"syzs"`、`"kde.qq.com"` 之类的常量。
- 每个渠道必须校验 buffer 的宿主 appid（protobuf 字段 3）与自己的 `HostAppID` 一致，防止串渠道。

---

## 7. 登录流水线（改动最小化）

`finalize_login` 只保留编排，不再出现 UAL：

```
1. creds   = channel::exchange(session.product, code, session)
2. seed    = describe(session.product, &creds)        // provider / identity / openid / 昵称
3. first   = channel::login_buffer(session.product, &creds, device)
4. ilink   = ilink::auth::manual_auth(&first, device) // 共享，不变
5. second  = channel::login_buffer(session.product, &creds, device)
6. save Account{provider, identity, openid, session{provider, credentials, login_buffer,
              launch_buffer, ..ilink}}
```

- `describe` 也按渠道分发（appstore/gameassist/qbbrowser 用 openid；pcmgr 用 `pcmgr:<account_id>`），放在 `channel/mod.rs`。
- 双 buffer 是现有产品的硬需求；每个渠道接入时必须验证“连续取两张都有效”，无效的渠道要在文档里标注（目前 ldplayer 已排除）。
- 失败仍执行 `forget_pending`，不重放一次性 code。

---

## 8. 保活

`keepalive_account` 只保留：

```
if !due(account, ahead) { return }
channel::refresh(account.provider, &mut creds)?   // 失败处理沿用现有策略
save(account)                                     // 先落盘
launch_buffer = channel::login_buffer(provider, &creds, device)?
```

- `due` 用 `channel::deadline(creds)`；appstore/gameassist/qbbrowser 用 `expires_at`，pcmgr 用 `next_renew_at`。
- 定时器、`keepalive_all`、提前 240s 全部不变。
- 锁的 key 从 openid 改为 `provider:identity`。

---

## 9. 存储与迁移

| 项 | 处理 |
|---|---|
| schema | 2 → 3；读取兼容 2 |
| `Session.ual` | `alias = "ual"` 自动读入 `credentials` |
| `Account.provider/identity` | 缺省时 `provider=appstore`、`identity=openid` |
| 账号文件名 | 新账号用 `provider-identity`；旧文件不改名，查询时按字段匹配 |
| `select/delete` | 参数改为 `provider + identity`（HTTP/CLI 兼容旧的单 openid 调用：provider 缺省 appstore） |
| pending | 旧文件无 product → appstore |
| 损坏文件 | 沿用 `accounts/*.json.corrupt` 机制 |

**不改 schema 也能跑**（serde 默认值），升到 3 只是为了表达“新结构”并方便以后加字段；是否升版在实施时再定。

---

## 10. API / CLI / UI

### HTTP

| 接口 | 变化 |
|---|---|
| `POST /api/ilink/login/qr` | body 增加 `product`（可空，默认 appstore）；返回增加 `product`、`channelName` |
| `GET /api/ilink/channels` | 新增：`[{id,name,available}]`，由 `Channel::all()` 生成 |
| `GET /api/ilink/accounts` | 每个账号增加 `provider`、`identity`、`providerName` |
| `POST /api/ilink/account/select` | 接受 `provider` + `identity`（旧 `openid` 仍可用） |
| `DELETE /api/ilink/account/{id}` | 同上 |
| `POST /api/ilink/account/keepalive` | 不变（`all=true` 覆盖全部渠道） |
| `POST /api/ilink/login/check` | 不变（sessionId 已隐含渠道） |

### CLI

```
wx-dump ilink login --channel gameassist
wx-dump ilink accounts
wx-dump ilink select gameassist:<openid>
```

`--channel` 缺省 appstore；非法值列出可用渠道。

### GUI（WMPFWorkbench）

- `dumpclient.LoginQR` 增加 product 参数（缺省空 → appstore）；
- 账号卡片显示渠道徽标；
- 「生成二维码」旁加渠道下拉，数据来自 `/api/ilink/channels`。

GUI 改造不在本仓库范围内，这里只约定 API 形状。

---

## 11. 新增 / 删除渠道的操作清单（可维护性核心）

### 新增一个渠道

1. `channel/mod.rs`：`Channel` 加枚举项；`ChannelSpec` 表加一行（appid/redirect/scope/state/identity）。
2. 新建 `channel/<name>.rs`，实现 `exchange / login_buffer / refresh / deadline` 四个函数。
3. `channel/mod.rs` 的四个分发 `match` 各加一行（编译器会提示）。
4. `describe()` 加身份映射（openid 或 `provider:<id>`）。
5. 测试：模块内 2–3 个单测（state 规则、buffer 宿主 appid、刷新）。
6. 手工验证：出码 → 扫码 → ManualAuth → 取两张 buffer → 启动一次。
7. 文档：渠道矩阵表补一行；在本文档“渠道状态”里标注可用/限制。

**不需要改**：`oauth.rs` 的轮询/图片、`ilink`、`wxa`、`store`、`server` 路由、GUI 逻辑（自动出现在 `/channels` 列表）。

### 删除一个渠道

1. 删 `channel/<name>.rs`；删枚举项与规格行。
2. 编译器会列出四个分发点，逐个删除。
3. 账号数据保留（`provider` 不再出现在列表即可）；如需清理，提供一次性脚本。
4. 文档标注废弃。

### 反模式（禁止）

- 在 `lib.rs` 里写 `match channel`；
- 为每个渠道复制二维码/ManualAuth 代码；
- 用 `Box<dyn Channel>` 或运行时注册表；
- 把渠道差异写成 `extra` 之外的自由 JSON；
- 用 `_ =>` 吞掉未处理渠道。

---

## 12. 测试方案（适度）

| 层 | 内容 | 数量 |
|---|---|---|
| 规格表 | 每个渠道的 appid/redirect/state 长度、state 规则 | 1 个表驱动 |
| 渠道模块 | exchange 请求形状、buffer 宿主 appid 校验、refresh 调度 | 每渠道 2–3 个 |
| 编排 | `finalize_login` 用假 channel 验证双 buffer 与账号字段；`keepalive` 按 provider 派发 | 3–4 个 |
| 迁移 | schema 2 文件 + 旧 pending 读取为 appstore | 2 个 |
| API | `product` 缺省/非法；`/channels` 列表；accounts 带 provider | 3 个 |

不引入新测试依赖；继续用 `TcpListener` 假服务器与 `tempfile`。目标新增 ≤ 20 个测试，不追求覆盖率数字。

---

## 13. 分步实施（每步一个提交）

| 步骤 | 内容 | 验收 |
|---|---|---|
| 0 | 本文档落库 | `docs` 提交 |
| 1 | 抽出 `http.rs`，新增 `channel/mod.rs` + `Channel` + 规格表，appstore 迁入 `channel/appstore.rs`，四个分发先只指向 appstore | 现有 83+45 测试全绿，行为不变 |
| 2 | `LoginSession.product/client_guid`、`Session.provider/credentials(alias ual)`、`Account.provider/identity`、store 查询按字段匹配 | 旧账号/旧 pending 可读；迁移测试通过 |
| 3 | 服务端 `product` 参数 + `/channels`；CLI `--channel`；accounts 输出 provider | appstore 旧调用零改动 |
| 4 | 接 gameassist（同宿主 appid，验证抽象） | 出码/换票/双 buffer/保活通过 |
| 5 | 接 qbbrowser | 同上 |
| 6 | 接 pcmgr | 同上 |
| 7 | 保活按 provider 分派 + 双 buffer 回归 | 定时器与手动 keepalive 均通过 |
| 8 | GUI 渠道选择（另一仓库） | 手选渠道可登录 |

提交信息建议：

```
refactor(remote): extract the channel spec and appstore module
feat(remote): carry the channel on sessions and accounts
feat(server): accept a product on QR login and list channels
feat(remote): add the gameassist channel
feat(remote): add the qbbrowser channel
feat(remote): add the pcmgr channel
feat(remote): dispatch keepalive by channel
```

---

## 14. 风险与待验证项

1. **ManualAuth 的 ilink app id 是否随渠道变化**：当前请求用常量 `ilinkapp_060000b7b93f6c`；pcmgr/qbbrowser 宿主不同，需实测请求头是否要换。
2. **双 buffer 可重复取**：pcmgr 的 20138、qbbrowser 的 kde、gameassist 的 syzs 都要验证“连续取两张都有效”，否则这些渠道无法支撑 WMPF 启动。
3. **宿主 appid 在启动链路是否被接受**：不同宿主的小程序目录/权限可能不同，需逐渠道跑一次真实启动。
4. **appstore 上游新变更**：与本文档无关，保持独立修复；多渠道改造不得改变 appstore 现有请求形状。
5. **渠道差异的真实性**：pcmgr/qbbrowser/gameassist 的签名、业务 id、错误码必须照 YYB 实现逐项对齐，不做“猜”。

---

## 15. 完成定义（DoD）

- [ ] appstore 行为、账号文件、API 响应完全兼容。
- [ ] 新增渠道只改 4 个文件（枚举/规格、模块、分发、测试），改完能编译、能登录。
- [ ] 删除渠道只删模块与枚举项，编译错误即清单。
- [ ] 四个分发点无 `_ =>`，新增枚举项必然编译失败直到补齐。
- [ ] 账号按 `(provider, identity)` 区分，同一微信多渠道并存。
- [ ] 旧账号/旧 pending 无需手工迁移即可使用。
- [ ] `cargo test -p wx-dump-remote`、`cargo test -p wx-dump-server` 全绿。

---

## 16. 实施记录（2026-12-14）

代码侧四个渠道全部接入完成，分发 `match` 已无 `_ =>` 兜底：新增枚举项会直接编译失败。

| 渠道 | 模块 | 扫码交接 | 登录 buffer | 续期 | 状态 |
|---|---|---|---|---|---|
| appstore | `oauth.rs` + `ual.rs` | `pcyyb_oauth` | `pc_yyb_auth` | `pcyyb_refresh_token` → `pcyyb_check_login` | 基线不变（上游 403 单独修） |
| gameassist | `channel/gameassist.rs` | `syzslogin/syzs_oauth` | 共享 `pc_yyb_auth` | `v3/syzs_refresh_token` → `v3/syzs_check_login` | 模块完成，未实测 |
| qbbrowser | `channel/qbbrowser.rs` | PBProxy `WXAuth` | `kde.qq.com` GetWxLoginBuffer | PBProxy `RefreshToken` | 模块完成，未实测 |
| pcmgr | `channel/pcmgr.rs` | `jprx.m.qq.com/data/3078/forward` | 原生服务命令 20138 | 原生服务命令 20042 | 模块完成，未实测 |

已验证（单元测试）：

- 每个渠道的请求形状：syzs 的查询参数与数值 state、WXAuth 的 PBProxy 帧与路由、PC Manager 的引导 KV 与包头序号、登录 buffer 的业务头与 Cookie。
- 应答解析与拒绝码：`-109`、`40030`、gateway/business 双码、scope 缺失。
- 票据归属校验：qbbrowser / pcmgr 的 buffer 必须在 protobuf 字段 3 里写明本渠道 host appid，否则拒收。
- 双 buffer：两个渠道各自验证“连续两次取票是两次独立上游请求，且不共享缓存”。
- 保活分派：四个渠道各存一个未到期的账号，`keepalive_all` 全部返回成功且不触网、不重写账号。
- 身份与截止时间：`appstore:openid` / `gameassist:openid` / `qbbrowser:openid` / `pcmgr:<account_id>`，PC Manager 按 `renewed_at + 半区间（<15 天则 60s）`。

未验证（本轮无法完成，需要真实扫码）：

- 各渠道上游的换票是否真的成功（无可用授权码）。
- 双 buffer 的上游有效性（只能验证请求确实发了两次）。
- ManualAuth 的 ilink app id 是否需按渠道更换（§14.1）。
- 宿主 appid 在 WMPF 启动链路是否被接受（§14.3）。

依赖变化：`wx-dump-remote` 新增 `rsa = 0.9`（纯 Rust，Android 交叉编译不需要 OpenSSL），只被 pcmgr 的引导加密封装使用。
