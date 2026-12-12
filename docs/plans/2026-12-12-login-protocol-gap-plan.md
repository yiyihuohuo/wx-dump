# 登录协议层差距补齐计划（对照 YYB-Go-Enhanced 0.3.21）

| 项 | 值 |
|---|---|
| 文档日期 | 2026-12-12 |
| 实施仓库 | `E:\wxxcx\wx-dump`（Rust sidecar，crate `wx-dump-remote`） |
| 基线提交 | `ec233c3`（main：`feat(remote): present the desktop client identity on the OAuth hand-back`） |
| 参考实现 | `E:\wxxcx\YYB-Go-Enhanced-main`，VERSION `0.3.21`，`internal/qr/qr.go` |
| 建议分支 | `research/login-protocol-gaps`（每步一个提交，不 push、不重新打包） |

---

## 1. 背景

1.1.3 已修复扫码登录的核心断点（`state` 32 hex、`guid == state`、`qimei36` 36 hex、回调带客户端身份），并已在真机完成一次成功登录。对照 YYB 的 Go 实现，仍存在若干**协议层差距**：客户端一致性、回调错误建模、代理失败处理。

本计划只处理这些差距。**已经等价或更优的部分不动**，不新增产品功能，不改动 GUI / 发布流程。

---

## 2. 目标与非目标

### 目标

- 让二维码渲染请求与回调请求在协议层呈现为**同一个客户端**（UA 一致）。
- 回调失败时保留**可诊断信息**（HTTP 状态、上游 `code`/`msg`、是否经过跳转），不再只剩 `status code 403`。
- 代理不可用时，**幂等请求**（二维码页、二维码图片）能回落直连；换票请求不回落（避免重复消费 code）。
- 用 8–12 个有针对性的测试固化以上契约，不追求 YYB 的 147 个测试规模。

### 非目标（本计划明确不做）

- 不改 `state` / `guid` / `qimei36` 的生成方式（已与 YYB 一致）。
- 不引入 cookie jar（评估见 §5.2，收益为零）。
- 不改动 `pending` 会话持久化、保活定时器、多账号存储、`launch_buffer` 逻辑。
- 不新增 HTTP API、CLI 参数、GUI 功能。
- 不实现 §8 的渠道覆盖，只做评估与记录。
- 不在本计划内重新打包 1.1.3 之后的发行版；发布需另行确认。

---

## 3. 现状基线（已达成，禁止回退）

| 能力 | 位置 | 状态 |
|---|---|---|
| `state` = 32 hex，创建时生成并写入 `pending/<uuid>.json` | `crates/wx-dump-remote/src/oauth.rs:229-232`、`store.rs:345` | ✅ |
| 回调复用 `session.state`，不重新生成 | `crates/wx-dump-remote/src/lib.rs:180` | ✅ |
| `guid` == `state` | `oauth.rs` `ClientIdentity` | ✅ |
| `qimei36` = 18 字节 → 36 hex | `oauth.rs:134-139` | ✅ |
| 回调携带身份 cookie（17 项） | `ual.rs:54` `exchange_code` | ✅ |
| 凭据从 3xx 的 `Set-Cookie` 收集 | `ual.rs` 重定向循环 | ✅ |
| 真机扫码成功（1.1.3，2026-12-12） | — | ✅ |

任何步骤都不得破坏以上行为；`oauth.rs` 中的 state/guid/qimei 相关单测必须保持通过。

---

## 4. 差距清单

| # | 差距 | YYB 做法 | 我们当前 | 处理 | 优先级 |
|---|---|---|---|---|---|
| G1 | 二维码页与回调的 UA 不一致 | 两处都用 `appstoreUserAgent`（`qr.go:37,203-206,506`） | `begin()` 用通用 `USER_AGENT`，回调才用 `YYB_USER_AGENT` | **实现**（步骤 1） | P0 |
| G2 | 回调失败丢失响应体与跳转信息 | `AppstoreCallbackError{Status,Reason,Redirected}`（`qr.go:471-531`） | 统一 `Error::Network("… status code 403")` | **实现**（步骤 2） | P0 |
| G3 | 代理不可用无直连回落 | `NewClientWithProxy(value, fallbackDirect)`（`qr.go:96-103`） | 只读环境变量，失败即失败 | **实现**（步骤 3） | P2 |
| G4 | 创建与回调是否共享 client/jar | 共享 `http.Client` + `cookieJar` | 手工携带 cookie，无 jar | **评估后不实施**（§5.2），用测试固化等价性（步骤 4） | — |
| G5 | 渠道覆盖 | appstore/pcmgr/qbbrowser/ldplayer/gameassist | 仅 appstore | **仅评估**（§8），不实现 | P3 |
| G6 | 无状态 code 换票 API | `GetLoginBufferFromCode` | 无 | 不做（产品不需要） | — |

> G1/G2/G3 之外的内容（保活、账号存储、pending 持久化、包下载）我们已经更完整，不属于"差距"，不在此计划内。

---

## 5. 设计决策

### 5.1 UA 选择

- 统一为一个常量 `YYB_USER_AGENT`，二维码页与回调共用。
- **版本串保持 `5.10.8200.6949`**：这是真客户端抓包值，且 1.1.3 已用它完成真机登录。
- YYB 实测的 `5.10.7600.6722` 作为注释记录；若网关策略变化，只改这一个常量即可，不在本计划内切换。
- 二维码图片下载（`image()`）保持现状，不参与 UA 统一，避免影响图片解析路径。

### 5.2 为什么不引入 cookie jar

YYB 用 `http.Client` 自带的 jar 贯穿创建与回调。我们的传输是 ureq 2.x，没有内置 jar；更关键的是**收益为零**：

- 二维码页在 `open.weixin.qq.com`，回调在 `yybadaccess.3g.qq.com`，域名不同，页面设置的 cookie 不会带到回调；
- 回调需要的 `guid`/`qimei36` 是我们自己生成的，本来就手工写入；
- 凭据本来就是从 `Set-Cookie` 逐跳收集的，等价于 jar。

因此 G4 只做**等价性测试**（步骤 4）：断言回调 `Cookie` 头里 `guid == state`、`qimei36` 为 36 hex、凭据能跨跳转收集。不新增 jar 抽象。

### 5.3 回调错误模型

新增 `CallbackError`（内部类型）：

```text
status: u16          // HTTP 状态
reason: String       // 上游 JSON 的 msg 或状态短语，最多 120 字符
code: String         // 上游 JSON 的 code（如 -107），可空
redirected: bool     // 是否已经跟随过至少一次 3xx
```

约束：

- **绝不回显 `code`、`state` 查询参数**；只保留上游返回的 `code`/`msg` 字段。
- 映射到现有 `Error::Upstream`，服务端 `remote_failure` 仍输出 `upstream_rejected`，GUI 文案结构不变，只是冒号后的内容变得可诊断。
- 响应体读取上限 512 字节，放在错误信息里的片段上限 200 字节。

### 5.4 代理回落边界

- 只对**幂等 GET** 生效：`begin()`（二维码页）、`image()`（二维码图片）。
- **换票不回落**：code 是一次性的，代理半途失败后直连重试可能导致 code 被消费或产生 403，风险大于收益。
- 触发条件：代理连接失败（`ureq::Error::Transport`），不针对 HTTP 4xx/5xx。
- 不新增配置项；行为固定。

---

## 6. 分步实施计划

> 每一步完成后立即 `git add` + `git commit`（不 push）。提交信息使用下方给定文案。
> 每步统一验证命令：
>
> ```bash
> cargo test -p wx-dump-remote
> cargo clippy -p wx-dump-remote --all-targets
> rustfmt --edition 2021 <本步修改的文件>   # 只格式化改动文件，避免全仓重排
> ```

### 步骤 0：基线确认与文档落库

- **改动**：新增本文件 `docs/plans/2026-12-12-login-protocol-gap-plan.md`。
- **验证**：`git status` 只包含该文件；基线提交为 `ec233c3`。
- **提交**：`docs(remote): add login protocol gap plan`
- **回滚**：删除该文件即可。

### 步骤 1：统一二维码页与回调的 UA（G1）

- **目标**：两处请求都使用 `YYB_USER_AGENT`。
- **改动文件**：
  - `crates/wx-dump-remote/src/oauth.rs`
- **实现要点**：
  1. 抽出纯函数 `pub(crate) fn oauth_url(state: &str) -> String`，`begin()` 改为调用它，行为不变。
  2. 新增 `fn get_with_user_agent(url, timeout, ua)`；`begin()` 使用 `YYB_USER_AGENT`，`image()` 保持 `get()`（通用 UA）。
  3. 不修改 `USER_AGENT` 常量本身（图片/其他调用仍在用）。
- **测试**（`oauth.rs` 测试模块）：
  - `oauth_url_carries_the_expected_parameters`：解析生成的 URL，断言 `appid`、`redirect_uri`、`scope`、`state`、`fast_login=1`、`self_redirect=true`。
  - `the_qr_page_uses_the_app_store_user_agent`：对 `YYB_USER_AGENT` 断言包含 `YYBAppClient/`；并通过一个小的内部 helper（返回 begin 使用的 UA）断言与回调一致，不发起网络。
- **验收**：`begin()` 发出的请求 UA 与 `exchange_code` 相同；二维码仍能生成（手动跑一次 `serve` + `POST /api/ilink/login/qr`）。
- **提交**：`refactor(remote): use the app-store user agent for the QR page`
- **回滚**：`git revert` 该提交。

### 步骤 2：回调错误建模（G2）

- **目标**：403/4xx 时错误信息包含状态、上游 `code`/`msg`、是否跳转过；不泄露 code/state。
- **改动文件**：
  - `crates/wx-dump-remote/src/ual.rs`（`exchange_code`）
  - `crates/wx-dump-remote/src/error.rs`（如需新增错误变体；优先复用 `Error::Upstream`）
- **实现要点**：
  1. 不直接用 `.call()` 的 `Err`；改为匹配 `ureq::Error::Status(code, response)`，读取最多 512B 响应体。
  2. 解析 JSON：取 `code`（数字）与 `msg`/`message`；失败则用状态短语。
  3. 记录 `redirected`（循环内是否发生过跳转）。
  4. 组装 `Error::Upstream("oauth callback {status} ({code}): {reason}")`；正文截断到 200B，且**移除任何 `code=`/`state=` 值**。
  5. 保留原有成功路径与「no access token」错误，不改语义。
- **测试**（本地 `TcpListener` 假服务器，见 §7）：
  - `a_callback_403_reports_status_and_reason`：返回 403 + `{"code":-107,"msg":"RC_NO_AUTH_ERR"}`，断言错误含 `403` 与 `RC_NO_AUTH_ERR`。
  - `a_callback_error_never_echoes_the_authorization_code`：断言错误字符串不含测试用 code。
  - `a_redirect_chain_marks_the_failure_as_redirected`：302 后返回 403，断言含 `redirected=true`（或等价标记）。
- **验收**：GUI 里 403 的错误文案能直接看到 `RC_NO_AUTH_ERR`，而不是只有 `status code 403`。
- **提交**：`feat(remote): report the OAuth callback status and upstream reason`
- **回滚**：`git revert`。

### 步骤 3：代理失败回落直连（G3，幂等请求）

- **目标**：环境变量指向不可达代理时，二维码页/图片仍能取到；换票行为不变。
- **改动文件**：
  - `crates/wx-dump-remote/src/oauth.rs`（`agent_with` / `get`）
- **实现要点**：
  1. 把代理解析从 `agent_with` 内部提到调用点：`agent_with(timeout, redirects, proxy: Option<ureq::Proxy>)`。
  2. `get()`/`get_with_user_agent()` 先带代理请求；若返回 `ureq::Error::Transport` 且代理来自环境变量，则用无代理 agent 重试一次。
  3. `exchange_code` 使用的 `agent_no_redirects` **不接入回落**。
  4. 代理存在但返回 4xx/5xx 时**不回落**（属于上游响应，不是代理故障）。
- **测试**：
  - `a_dead_proxy_falls_back_to_direct`：本地假服务器 + `proxy=Some("http://127.0.0.1:1")`，断言最终 200。
  - `the_code_exchange_never_falls_back`：同一代理配置下，断言换票返回错误而不是直连成功（用假服务器计数请求数为 0）。
  - 测试通过参数注入代理，不修改进程环境变量，避免并行测试互相影响。
- **验收**：手动设置 `HTTPS_PROXY=http://127.0.0.1:1` 启动 sidecar，二维码仍能生成。
- **提交**：`fix(remote): fall back to a direct connection when the proxy is unreachable`
- **回滚**：`git revert`。

### 步骤 4：等价性回归（G4 + 契约固化）

- **目标**：用测试锁定"不引入 jar 也等价"的结论，并为后续改动提供护栏。
- **改动文件**：
  - `crates/wx-dump-remote/src/ual.rs`（测试）
  - `crates/wx-dump-remote/src/oauth.rs`（测试）
- **实现要点**：只加测试，不改产品代码（如需把 `exchange_code` 拆出 `exchange_code_at(base)` 以便本地测试，属于测试性重构，保持公开 API 不变）。
- **测试**：
  - `the_hand_back_sends_guid_equal_to_state_and_a_qimei36`：断言回调请求头。
  - `credentials_are_harvested_across_redirects`：两跳 `Set-Cookie`，断言 access_token/openid/refresh_token 都被吸收。
  - `pending_state_is_thirty_two_hex`：`LoginSession` 写入/读回后 state 长度 32、`identity.guid == state`。
- **验收**：以上测试与步骤 1–3 的测试全部通过；`cargo test -p wx-dump-remote` 总数为「原 77 + 新增 ≤ 12」。
- **提交**：`test(remote): lock the QR hand-back contract`
- **回滚**：`git revert`。

### 步骤 5：渠道覆盖评估（只记录，不实现）

- **改动**：在本文档 §8 补充评估结论与结论日期；如需要，另开 issue/任务，不写代码。
- **提交**：`docs(remote): record scan channel evaluation`
- **回滚**：`git revert`。

> 步骤 5 完成后，本计划关闭。是否进入渠道实现由产品侧单独立项，优先级低于本计划全部内容。

---

## 7. 测试方案

### 7.1 分层

| 层 | 目的 | 手段 | 是否进 CI |
|---|---|---|---|
| 单元 | URL 参数、UA 常量、state/guid/qimei 不变量 | 纯函数 + 现有测试模块 | 是 |
| 本地假服务器 | 回调头、跳转、错误体、代理回落 | `std::net::TcpListener`，127.0.0.1 随机端口，2 跳以内 | 是 |
| 手动实网 | 二维码可生成、真机可登录 | `serve` + 手机扫码 | 否（每次发布前一次） |
| 网关契约 | 403 条件矩阵复核 | 文档记录 + 手动 curl | 否（网关变更时） |

### 7.2 本地假服务器约定

- 每个测试自己 `TcpListener::bind("127.0.0.1:0")`，读取请求头到 `\r\n\r\n`，按脚本返回 302/200/403。
- 断言时把请求头转小写再匹配，避免大小写差异。
- 测试内**不修改进程环境变量**；代理通过参数注入。
- 假服务器线程 join，避免测试间串扰。

### 7.3 测试预算

- 新增测试上限 **12 个**；不追求覆盖率数字。
- 不引入新测试依赖（继续用 `std` + 现有 `tempfile`）。
- 不复制 YYB 的表驱动大套件；每个测试只验证一个契约。

### 7.4 网关条件矩阵（2026-12-12 实测，假 code）

| 条件 | 结果 |
|---|---|
| state 32 hex + `guid`==state + `qimei36` | 200（`-107`，code 无效） |
| state 16 hex + 全套 cookie | 403 |
| state 32 hex + `guid`≠state | 403 |
| state 32 hex + 仅 `guid` | 403 |
| state 32 hex + 仅 `qimei36` | 403 |

用途：网关变更时按此表手动复核；**不写成自动测试**（依赖外网与真实 code）。

---

## 8. 渠道覆盖 TODO（低优先级，不实现）

目标：判断各渠道能否与 appstore 完全一致，而不是现在就做。

| 渠道 | OAuth 入口 | state 规则 | 凭据交换 | 与 appstore 能否完全一致 | 结论 |
|---|---|---|---|---|---|
| appstore | `open.weixin.qq.com/connect/qrconnect`，appid `wxd4497…` | 32 hex，`guid`==state | `yybadaccess/pc_yyb/*` | 基线 | 已实现 |
| pcmgr | redirect `security.guanjia.qq.com/login` | 固定 `"233"` | 未知，疑走管家自己的鉴权 | **否**：state 规则与网关要求冲突 | 需单独立项 |
| qbbrowser | redirect `go.browser.qq.com/wx-login.html` | 32 hex | 未知，businessid/端点可能不同 | **未验证**，不能假定一致 | 需抓包验证 |
| ldplayer | redirect 指向雷电 | 固定 `"ldplayer"`（非 hex） | 未知 | **否**：state 规则不同 | 需单独立项 |
| gameassist | 独立 appid，数值 state | 数值；非数值会 `-109` | 未知 | **否**：协议语义不同 | 需单独立项 |

评估要点（实现前必须回答）：

1. 该渠道的回调网关是否同样要求 `guid == state`、`qimei36`、32 hex？
2. 凭据接口的 `businessid` 与签名 key 是否与 `pc_yyb` 相同？
3. `login_buffer` 的结构是否一致（能否直接喂给现有 ManualAuth）？
4. 是否有真实账号可做回归（至少 1 个）？

在上述问题有确定答案前，不排期、不写代码。

### 评估结论（2026-12-12）

- 依据 YYB `internal/qr/qr.go:131-187` 的分支实现：pcmgr 固定 `state="233"`、ldplayer 固定 `state="ldplayer"`（非 hex）、gameassist 使用数值 state 且非数值会被拒（`-109`）。这三者与「32 hex + `guid` == state」的网关规则**结构性冲突**，不能复用 appstore 的换票链路。
- qbbrowser 使用 32 hex state，但 appid、redirect、凭据 businessid 均未知，未验证；不能假定与 appstore 完全一致。
- 结论：本期只保留 appstore；渠道覆盖不排期。若产品确有多渠道需求，按渠道单独立项，先完成抓包与凭据端点确认，再评估实现。

---

## 9. 风险与回滚

| 风险 | 影响 | 缓解 |
|---|---|---|
| 二维码页换 UA 后 HTML 结构变化，`parse_uuid` 失效 | 无法出码 | 步骤 1 后手动出码一次；保留 5 个正则模式；失败则回滚该提交 |
| 错误信息包含敏感值 | 凭据/ code 泄露到 UI/日志 | 只保留上游 `code`/`msg`，截断 + 过滤 `code=`/`state=`；单测覆盖 |
| 代理回落对换票生效导致 code 二次消费 | 403/会话失败 | 回落仅限幂等 GET；单测断言换票不回落 |
| 测试改动格式化整个文件 | diff 噪声 | 只对改动文件跑 rustfmt；评审看 `git diff --stat` |
| 误改已达成行为 | 登录回退 | 步骤 0 列出的基线单测必须保持通过 |

回滚单位是单个提交；步骤 0 的文档提交可保留。

---

## 10. 完成定义（DoD）

- [ ] 步骤 0–4 的提交全部落地，每步一个 commit，提交信息与本文一致。
- [ ] `cargo test -p wx-dump-remote` 全绿，新增测试 ≤ 12。
- [ ] `cargo clippy -p wx-dump-remote --all-targets` 无新增告警。
- [ ] 手动：`serve` 后出码成功；真机扫码一次成功（记录日期与结果）。
- [ ] 403 场景下错误信息包含状态与上游 `code`/`msg`。
- [ ] 死代理场景下二维码仍可生成；换票不回落。
- [ ] §8 渠道评估有结论，但未写实现代码。
- [ ] 未改动 GUI、未重新打包、未部署。

---

## 11. 附录

### 11.1 关键代码位置

| 内容 | 路径 |
|---|---|
| UA / state / 身份生成 | `crates/wx-dump-remote/src/oauth.rs`（`USER_AGENT`、`YYB_USER_AGENT`、`ClientIdentity`、`begin`、`random_hex`） |
| 回调换票 | `crates/wx-dump-remote/src/ual.rs`（`exchange_code`、`cookie_jar`、`set_cookie`） |
| 登录收尾 | `crates/wx-dump-remote/src/lib.rs`（`finalize_login`） |
| 会话持久化 | `crates/wx-dump-remote/src/store.rs`（`remember_pending` / `pending`） |
| 服务端错误映射 | `crates/wx-dump-server/src/api.rs`（`remote_failure`） |

### 11.2 参考实现位置（YYB 0.3.21）

| 内容 | 路径 |
|---|---|
| UA 常量 | `internal/qr/qr.go:37` |
| OAuthURL / state | `internal/qr/qr.go:131-141` |
| 会话（jar、guid=state、qimei） | `internal/qr/qr.go:189-247` |
| 回调换票 | `internal/qr/qr.go:484-531` |
| 回调错误类型 | `internal/qr/qr.go:471-482` |
| randomHex | `internal/qr/qr.go:655` |

### 11.3 与 1.1.3 的关系

本计划全部完成后，sidecar 行为变化仅限：UA 一致性、错误信息、代理回落。登录成功路径的请求形状（state/guid/qimei/cookie）**保持不变**，因此不需要重新做真机兼容性验证以外的工作。

### 11.4 运维提醒（不属于本计划）

- sidecar 版本号仍为 `1.0.0`，新旧二进制无法从 `/api/health` 区分；建议另立任务加构建标识。
- `dumpclient.Ensure` 只按端口可达性复用 sidecar，升级后可能复用旧进程；建议另立任务校验进程路径。
