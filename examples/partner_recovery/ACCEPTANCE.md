# 合作方恢复流程：传输验收约定（Rack::Test 本地版）

本约定用一个**虚构表单**和一个**本地 Rack 应用**，把合作方恢复的提交—跳转链路拆成可执行断言，
明确本地 `Rack::Test` 能为“请求承诺”担保到哪一层，以及部署端仍需用真实客户端确认的条件。

- 运行环境：`ruby 4.0.7` / `rack 3.2.8` / `rack-test 2.3.0`
- 运行测试：`ruby -w examples/partner_recovery/partner_recovery_acceptance_spec.rb`
- 观察打印：`ruby examples/partner_recovery/inspect_flow.rb`

## 1. 链路与三个入口

| 跳 | 入口（应用路由） | 期望方法 | 应用返回 | 相对 `Location` | 解析后目标 |
|----|------------------|----------|----------|------------------|------------|
| 1 | `POST /partners/recovery`（原入口） | POST | 307 | `intake` | `http://example.org/partners/intake` |
| 2 | `POST /partners/intake`（受理入口） | POST | 303 | `result?case=PR-7781` | `http://example.org/partners/result?case=PR-7781` |
| 3 | `GET /partners/result`（结果页） | GET | 200 | — | — |

确认文案在受理入口的 303 响应体与结果页 200 响应体中**完全相同**：

> 恢复申请已受理，确认编号 PR-7781。请保留该编号用于后续查询。

## 2. 两条证据流严格分开

- **应用本身的观察**：`PartnerRecoveryApp#observations`。只记录每次 `call(env)`
  时应用真正从 Rack 环境里读到的东西——HTTP 方法、路径/查询、`Content-Type`/`Content-Length`、
  **实际读取的原始正文**、解析后的关键参数、`Referer`。
- **测试客户端的行为**：spec 中的 `Transition` / `inspect_flow.rb` 中的跳转记录。记录客户端为了
  **构造下一次请求**所做的决定——响应状态、应用发出的相对 `Location`、按 RFC 7231 解析出的目标、
  下一跳选用的动词与是否携带正文。

关键区分：应用只能被动观察“收到了什么”；“要不要跟随、用什么方法跟随、相对地址解析成什么”
是 `Rack::Test::Session#follow_redirect!` 的客户端职责（见 `lib/rack/test.rb` 的 `follow_redirect!`）。

## 3. 两条终局链

- **完整链**：`POST /recovery` →（手动）`follow_redirect!` → `POST /intake` →（手动）
  `follow_redirect!` → `GET /result`。应用观察到 3 次请求，终局 200，显示确认文案。
- **第二跳前停止的链**：只跟随 307，停在受理入口返回的 **303**，不再 `follow_redirect!`。
  应用只观察到 2 次 POST，从未收到对 `/result` 的请求；客户端手里持有 303 的跳转承诺，
  其响应体同样显示确认文案。

两条链的终局（一个是结果页 200，一个是停在 303 响应体）展示**同一份确认文案**。

## 4. 本地测试对“请求承诺”的验收项

下列每条都由 `partner_recovery_acceptance_spec.rb` 的断言从**实收数据**确认（共 52 条断言）。

### 4.1 一次保持原请求语义的提交（307）

- 原入口只接受 `POST`，其它动词返回 `405` 且 `Allow: POST`。
- 受理入口实收方法仍为 `POST`，与原入口一致。
- 两跳**原始正文逐字节相同**（同一 urlencoded 字符串，`Content-Length` 均为 188）。
- 两跳 `Content-Type` 相同，解析出的关键参数（`case_ref`、`partner_id`、联系人、原因）完全一致。
- 即 307 的承诺是“**方法不变、正文重放**”，由应用在第二跳实收侧证实，而非仅看状态码。

### 4.2 一次变成读请求的跳转（303）

- 结果页实收方法为 `GET`，原始正文为空，没有 `Content-Type`/`Content-Length`。
- 提交数据不再出现在正文，业务标识只通过查询串 `case=PR-7781` 传递，参数解析为 `{"case"=>"PR-7781"}`。
- 即 303 的承诺是“**转为 GET 且丢弃提交正文**”，由应用在第三跳实收侧证实。
- 结果页只接受 `GET`，对其 `POST` 返回 `405` 且 `Allow: GET`，防止语义被反向破坏。

### 4.3 相对 Location 的解析

- 两个 `Location` 都发相对引用（`intake`、`result?case=...`），不含主机名。
- 客户端按 `URI.parse(当前请求URL) + URI.parse(Location)`（RFC 7231 §7.1.2 合并规则）解析，
  分别得到 `…/partners/intake` 与 `…/partners/result?case=PR-7781`，并与应用实收路径一致。

### 4.4 客户端附带行为（属于客户端，不属于应用承诺）

- 每次 `follow_redirect!` 自动补 `Referer` 为上一跳 URL（应用侧 `referer` 字段可核对）。
- `Rack::Test` **不会自动跟随**任何重定向，必须显式调用 `follow_redirect!`；“停在第二跳前”因此天然可控。

## 5. 本地测试的能力边界

`Rack::Test` 在**同一进程内**直接调用 Rack 应用的 `call(env)`，没有真实 TCP/TLS 套接字、
没有真正的用户代理。因此本地测试证明的是**应用契约 + 一个合规客户端实现的跟随算法**，
不是线上网络行为：

- 证明的是 Rack 环境层面的方法/正文/头部与路由响应，不是线缆上的真实 HTTP 报文。
- `follow_redirect!` 的 307/303 处理是 **rack-test 自身的实现**（2.3.0 中：307/308 保留方法并重放
  可回退输入，其余状态含 303 一律转 GET）。旧版本/其它语言客户端可能不同，不能据此外推所有 UA。
- 无真实 DNS、连接复用、TLS 协商、HSTS、代理与跨域（CORS）环节。
- Cookie/会话在本地由 `Rack::Test::CookieJar` 模拟，不代表浏览器的 `SameSite`/`Secure`/`HttpOnly` 实际行为。
- 无用户级行为：刷新重发、后退/前进、多标签页、表单自动补全或浏览器对 307 的历史处理差异。

## 6. 部署端仍需用真实客户端确认的条件

接入方在预发/生产环境应使用真实浏览器与服务端 SDK 至少确认：

1. **307 重放**：真实 UA 对 307 确实以相同方法和正文重发，且不弹出“重新提交表单”提示，
   跨主机/跨路径重放时正文与鉴权头未被丢弃。
2. **303 转 GET**：真实 UA 对 303 转为 GET，地址栏落到结果页 URL，刷新不再重复提交（防重复受理）。
3. **相对 Location 兼容**：目标浏览器、移动端 WebView、企业代理对相对引用（含带查询串的形式）解析一致。
4. **TLS 与安全头**：HTTPS 全程、HSTS、`Secure`/`HttpOnly`/`SameSite` Cookie、CORS 与 CSRF 策略生效。
5. **鉴权与会话保持**：跳转过程中 Cookie/Token（含跨子域、`SameSite=Lax/Strict`）按预期携带。
6. **幂等与重复提交**：307 重放期间网络重试、用户双击、超时重试不会造成重复受理；服务端具备幂等键。
7. **非可回退输入**：流式/大文件上传等不可 `rewind` 的输入在真实服务器上的重放行为
   （rack-test 对不可回退输入退化为重放解析后的表单参数，线上需另行验证）。
8. **可观测性**：用真实抓包/访问日志核对三段请求的方法、状态码、`Location` 与正文大小，
   与本地 `observations` 记录逐项对齐。

## 7. 复现步骤

```sh
cd examples/partner_recovery
ruby -w partner_recovery_acceptance_spec.rb   # 3 runs, 52 assertions, 0 failures
ruby inspect_flow.rb                          # 打印应用观察 + 客户端跳转两张表
```
