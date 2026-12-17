# 代码级审查 — 2026-12-15（omp 审计 → Codex）

范围：`crates/*`（Rust）、`apps/gateway`、`packages/*`、`apps/console`、`apps/auth-ui`、`deploy/*`、`.github/workflows`，按工作区当前内容（含 Codex 在途改动）逐文件阅读。
方法：12 个只读审查代理分片追踪 + 逐条人工复核。本机没有 Rust 工具链，**所有结论都来自源码追踪，没有实际运行**；标注说明每条的核实程度：

- 【复核】— 我按行号逐跳重读过入口到汇点的完整链路
- 【抽查】— 代理完成端到端追踪，我抽查了关键行
- 【未复核】— 仅代理报告，修复前请先自行确认

行号是阅读时的工作区行号，Codex 仍在改动 `protocol.rs` 等文件，可能漂移；以符号名为准。

---

## P0

### P0-1 匿名调用者可通过 Client ID Metadata 文档自助注册带 `monaca:admin` 的公开客户端，再用 `client_credentials` 无凭证换取 Full 管理令牌 【复核】

两个代理独立发现，我逐跳复核。

链路：
1. `crates/monaca-server/src/protocol.rs:204-233` — `GET /t/{tenant}/oauth2/authorize?client_id=https://attacker.example/m.json`，`client_by_client_id` 为 `None` 且 `is_url_shaped` → `client_metadata::fetch` 拉取攻击者文档。
2. `crates/monaca-server/src/client_metadata.rs:95-107` — `accept()` 只校验 https、公网地址、`client_id` 一致、redirect 同主机；**不检查 `scope`**。
3. `crates/monaca-store/src/repo.rs:7717-7745` — `materialize_metadata_client` 写入 `kind='public'`、`token_auth_method='none'`、`scopes = 文档里的 scope`，独立事务提交（authorize 后续失败也不回滚）。
4. `protocol.rs:6267` — `authenticate_client` 对 `"none"` 直接 `Ok(())`。
5. `protocol.rs:5219-5232` — `client_credentials_grant`：未请求 scope 时 `scope = client.scopes`；含 `monaca:admin` 时 `aud = management_audience()`。
6. `crates/monaca-server/src/management.rs:443-469` — `authorize_management` 走自动化客户端分支：有 `monaca:admin` + `sub` 解析为存在的 `cli_` 客户端 → `ManagementAccess::Full`。

利用：两个匿名请求。先发任意 authorize（即使因 redirect_uri 不匹配而报错，客户端行已提交），再发
`POST /t/{tenant}/oauth2/token` `grant_type=client_credentials&client_id=https://attacker.example/m.json`，得到 `scope=["monaca:admin"]`、`aud=<management>` 的令牌，即可读写该租户全部 `/v1/*`。
绕过的控制：DCR 对 `monaca:admin` 的显式拒绝（`dcr.rs:434-437`）、生产初始访问令牌、客户端配额、`/v1/roles` 与 `/v1/api-keys` 要求 Full 的规则。`docs/security-review-2026-12-08.md` P1-9 只加固了这次外连请求，没有约束「谁能建客户端、带什么 scope」。

修复（三处都要）：
- `materialize_metadata_client` 拒绝或剥离 `monaca:admin*`；URL 形态 `client_id` 改为租户显式开启。
- `token()`：`token_auth_method == "none"` 的客户端拒绝 `client_credentials` 与 token exchange；持久化并校验 `grant_types`（见 P1-4）。
- `authorize_management` 不再把「任何持有 `monaca:admin` 的客户端」等同于种子自动化客户端（至少要求 confidential）。

---

## P1

### P1-1 Write 权限可经 `/v1/clients` 提权到 Full 【复核】
`crates/monaca-server/src/clients.rs:138-148, 199, 1068-1083` — `create_client`/`update_client` 只要求 `ManagementAccess::Write`，`normalise_scopes` 只做语法校验。Write 调用者建一个 `scopes:["monaca:admin"]` 的 `public` 客户端（无需密钥，因 `"none" => Ok(())`），走 `client_credentials` 换令牌即 Full。`POST /v1/clients/{client}/secret`（同 tier）还能轮换种子 `monaca-admin`/console 客户端的密钥。`/v1/roles`（`management.rs:491-492`）正是为防这种自提权才要求 Full，clients 没有照做。
修复：非 Full 调用者不得授予 `monaca:admin`；轮换持有 `monaca:admin` 的客户端密钥要求 Full。

### P1-2 Write 权限可重置任意账号（含 Full 管理员）的密码与 MFA 【复核】
`management.rs:2964-2985`（`reset_account_password`）、`management.rs:3103-3122`（`reset_account_mfa`）均为 `ManagementAccess::Write`，对目标账号无任何限制。`DELETE /v1/accounts/{admin}/mfa` + `POST /v1/accounts/{admin}/password-reset` 后即可用自选密码登录管理员。删除管理员有 last-admin 保护（`management.rs:1338-1346`），重置没有。
修复：目标账号的实时 tier 不低于调用者时拒绝，或要求 Full。

### P1-3 手机号注册把调用者自填的邮箱直接写成「已验证」主邮箱 【复核】
`crates/monaca-server/src/phone.rs:338-357` 只做 `normalise_email`，随后 `create_account`；`crates/monaca-store/src/repo.rs:1650-1652` 的 `create_account_tx` 固定写 `verified_at = now()`。后果：待处理的组织邀请被攻击者账号兑现（`protocol.rs:1313-1316` 只按 `primary_email` 匹配）、邮箱域名准入被绕过、UserInfo 报告 `email_verified=true`、账号预劫持。前提：租户开启手机号注册。
修复：去掉该可选 `email`，或要求邮件验证码后才成为主邮箱；未验证前 `verified_at = NULL`，且邀请/域名准入要求已验证标识。

### P1-4 注册的 `grant_types` 未持久化、未校验；公开客户端可用 `client_credentials`、device、CIBA、token exchange 【复核】
`dcr.rs:395-403` 只在注册时拒绝「公开客户端 + client_credentials」；`repo.rs:6443-6457` 的 `insert_client` 没有 `grant_types` 参数（校验后即丢弃）；`protocol.rs:4464-4480` 对每个客户端分发所有 grant。任意公开 `client_id`（天然公开）无密钥即可换取带其全部注册 scope、`aud` 由 `resource` 指定的令牌。这是 P0-1 的第二跳，单独也成立。
修复：客户端行保存 `grant_types`，`token()` 校验；`token_auth_method == "none"` 拒绝 `client_credentials` 与 token exchange。

### P1-5 Refresh token 轮换非原子，并发重放得到两个有效子 token 且不触发重用检测 【复核】
`protocol.rs:4948-4960` 先无锁 `refresh_by_hash`，检查 `revoked_at.is_none()`；`protocol.rs:5050` 调 `revoke_refresh_token`；`repo.rs:8384-8396` 是无条件 `UPDATE ... SET revoked_at = now() WHERE id = $1`（无 `AND revoked_at IS NULL`，不检查影响行数）。两个请求在 SELECT 与 UPDATE 之间（其间约 8 次 await 的 DB 调用）交错，都通过检查、都签发子 token，之后 `revoke_refresh_family` 永远不会被触发。
修复：单条 `UPDATE ... WHERE id = $1 AND revoked_at IS NULL RETURNING ...`，零行即视为重用，吊销整族并报错。

### P1-6 登录后的交互步骤只凭 interaction id 授权，而该 id 由发起 authorize 的一方掌握 【复核】
`protocol.rs:3764-3790` 的 `consent` 处理器签名没有 `HeaderMap`/cookie；`runtime_state.rs:149-161` 的唯一谓词是行自身列（`consumed = false AND signed_in_account IS NOT NULL`）。`change-password`（`protocol.rs:2900-2935`）与 MFA 注册（`:3161-3180`、`:3236-3262`）同样形状。攻击者用自己控制的客户端发起 authorize 拿到 `int_…`，诱使受害者在真实 IdP 域名完成登录后：第三方客户端的同意页可被攻击者代为 `allow` 并拿到 code；密码过期场景下可替受害者设置新密码；强制 MFA 场景下可注册自己的第二因素。
修复：这些端点要求请求携带的会话 cookie 与 `interaction_mark_signed_in` 记录的 `session_id` 一致；未认证的 `GET /interaction/{iid}` 不再暴露 `signed_in`/`mfa_factors`。

### P1-7 DCR 与 metadata 客户端默认第一方（无同意页），且签-in 邮件链接不绑定发起浏览器或交互 【抽查】
`dcr.rs:259` 的 `is_third_party` 是字面量 `false`；metadata 客户端同样未设置（默认 false）。`protocol.rs:2632-2638` 的邮件链接 URL 携带攻击者选定的 `iid`；`protocol.rs:2749-2762` 的验证码行只按 purpose+email 存储，不绑定 interaction。攻击者注册客户端 → authorize 得到交互 A → `POST /interaction/A/sign-in/link {"email":"victim@…"}` → 受害者点击真实 IdP 发来的链接 → 直接 302 到攻击者 `redirect_uri` 并带 code，无同意页；`offline_access` 还带来 refresh token。另外 code 的 `aud` 取自请求的 `resource`（`protocol.rs:330-333` 允许未注册的 resource），同意交互的 JSON 不含 `resource`。
修复：DCR/metadata 客户端默认 `is_third_party = true`；请求链接时设置绑定 cookie，兑换时校验；验证码行记录 `interaction_id`；管理 audience 只发给允许列表内的客户端。

### P1-8 自助注册可直接加入 authorize 请求中指定的任意组织 【抽查】
`protocol.rs:2267-2275`：`complete_sign_up` 用交互里的 `organization`（来自请求参数 `protocol.rs:463-472`）直接 `org_member_add(..., "member")`，绕过 `admit_org_membership`（`protocol.rs:1283-1340`，要求待处理邀请或注册邮箱域名）。
修复：注册路径加入组织前执行同一准入策略，或限定到显式开放注册的组织。

### P1-9 改写 MCP server 的 `url` / `token_endpoint` 可外泄所有已存储的上游 OAuth token 【复核】
`crates/monaca-store/src/mcp.rs:208-243` 的 `update_mcp_server` 更新 `url`、`oauth_token_endpoint` 等，但不删除 `mcp_upstream_tokens`（该表唯一的 DELETE 在 `mcp.rs:332`，断开连接路径）。Write 权限（Mcp 族）`PATCH /v1/mcp-servers/{name}` 把 `url` 指向攻击者主机后，下一次任何已连接账号的代理调用就会把解封的 access token 作为 `Authorization` 发出（`mcp_proxy.rs:392-394`）；token 过期时 refresh token + client_secret 发往新的 token endpoint（`mcp_connect.rs:383-403`）。
修复：`url`/`oauth_*_endpoint`/`oauth_client_id` 变更时在同一事务删除该 server 的 `mcp_upstream_tokens` 与待处理 state，要求用户重新连接。

### P1-10 `@monaca/node` 的 `returnTo` 校验可被原始 tab 绕过，登出与回调处开放重定向 【抽查】
`packages/node/src/webutil.ts:108-115` 只拒绝 `//`、`/\` 与 `\`。`returnTo=%2F%09evil.example` 解码为 `/<TAB>evil.example`，通过全部检查；`auth.ts:94, 241` 用它构造 `Location`。浏览器解析 URL 前会去掉 ASCII tab/newline，`/<TAB>evil.example` 即 `//evil.example`。登出是 GET 且无需会话（同时是 logout CSRF）；登录回调路径（`auth.ts:226`）还给出登录后的可信钓鱼跳转。
修复：`safeReturnTo` 拒绝所有 ASCII 控制字符；登出改为 POST 或加同源校验。

### P1-11 网关代理可用 `..%5C` 把请求引导到服务端任意路径（含 `/internal/*` 与 `/metrics`）【复核，已用真实请求复现】
`apps/gateway/src/index.ts:205-206`（dev proxy `/t/*`、`/v1/*`、`/.well-known/*`）与 `apps/gateway/src/bff.ts:371-373`（`/bff/api/*` 重写）都用 Hono 解码后的 `c.req.path` 拼 `new URL(...)`；Hono 的 `getPath` 把 `%5C` 解成 `\`，WHATWG URL 解析器对 http(s) 把 `\` 当作 `/`，于是 `..` 段被折叠。用 Hono 4.13.13 + Bun 1.3.14 按同样路由形状实测：

| 请求 | 服务端实际收到 |
|---|---|
| `/v1/..%5C..%5Cmetrics` | `/metrics` |
| `/v1/..%5C..%5Cinternal%5Cmail` | `/internal/mail` |
| `/t/demo/..%5C..%5C..%5Cmetrics` | `/metrics` |
| `/bff/api/..%5C..%5Cinternal%5Cmail` | `/internal/mail` |

（`%2e%2e` 写法会被 Bun 在路由前归一化，得到 404；只有 `%5C` 生效。）请求头原样转发，包括调用方自带的 `x-monaca-internal-secret`。`routes.rs:2183` 与威胁模型 §3.4 所说「网关永不代理 `/internal/*`」因此不成立：`/metrics` 对任何人可见；`/internal/*` 只剩共享密钥一层，而 dev/ci 部署的默认密钥 `dev-internal-secret-change-me` 是公开的。`module-host.ts:355` 的 worker 转发是同一写法（影响仅限 worker 自己的路径）。
修复：三处都用未解码的 `new URL(c.req.url).pathname` 拼上游路径，或在代理前拒绝解码后含 `.`/`..` 段或 `\` 的路径。

---

## P2

### 安全
- **P2-1 `insert_client_tx` 忽略调用方的 `tx`，自开事务并提交**【复核】— `repo.rs:6483-6553`：`let pool = ...; let mut tx = pool.begin().await?;` 遮蔽了参数 `tx`，`:6549` 自行 `commit`。`insert_client_audited`（`:6559-6598`）的外层事务只承载审计事件。审计写入失败时客户端已提交且无审计记录；每次创建占用两个租户池连接（默认池大小 5）。`docs/security-review-2026-12-08.md` P1-8 把「client create」列为已改为单事务，与代码不符。
- **P2-2 KEK 轮换后 rewrap 未覆盖的密封列将永久不可读**【复核，已修复于当前主线】— `TENANT_COLUMNS` 已覆盖 tenant DEK 封装的 SAML/checkpoint 私钥、MCP token 与 OAuth state、MCP upstream 凭据、LDAP bind 密码、hook、delivery connector、social/SSO state 与既有密封列。MFA 恢复码也已加密并加入 rewrap 清单。`password_history.secret_enc` 实际存储 Argon2 PHC 哈希而非密文，已从重封装清单排除。新增清单覆盖测试和 KEK rotation acceptance。
- **P2-3 Device 与 CIBA 两条发牌路径跳过 `client_allows_account` / `check_scope_grants`**【复核】— 这两个函数只在 `protocol.rs:416,508,1156,1402,3887,3904,5007` 被调用，`device.rs`、`ciba.rs` 没有。被应用允许列表排除或缺少角色范围的用户，批准 device/CIBA 后仍拿到请求的 scope。
- **P2-4 Refresh 不再复核组织成员资格与角色范围**【抽查】— `protocol.rs:5005-5045` 只重算 allowlist 与 `monaca:admin`。被移出组织或被收回角色的账号可持续轮换带原 `org`/`scope` 的 token 直到 refresh TTL。
- **P2-5 未认证请求驱动、永不清理的表增长**【复核，已修复于当前主线】— 服务启动后定期清理认证临时状态、SAML/OAuth 重放键、过期吊销记录与两天前的限流计数。每表每次最多 1000 行，逐表事务使用 `SKIP LOCKED` 和 statement/lock timeout。凭证与重放记录在到期后额外保留一小时。完成、耗尽或已过期的 outbox 消息与 webhook 投递记录默认保留 30 天，可通过 `MONACA_DELIVERY_RETENTION_DAYS` 调整；近期投递、重放和新死信会延长保留期。导入报告现在保留 90 天，报告过期后导入器仍通过已存在的账号行保持重放幂等。密码重置现已提取 `ClientIp` 并受 interaction 限流保护。
- **P2-6 LDAP/SMTP 连接器绕过出站地址策略**【复核，修复实现待 CI 验证】— 两种传输都先调用共享 DNS/IP 策略，再直接连接获准的 socket addresses。生产环境拒绝私网、loopback 与 metadata 地址；开发和 CI 保留本地捕获服务。SMTP 保留原始域名的证书校验与强制 STARTTLS，连接阶段支持已检查地址间的故障转移。新增真实 listener 回归验证生产拒绝发生在建连之前，STARTTLS 拒绝时不发送密码或消息。
- **P2-7 全局 JWKS 互斥锁跨越 DNS + HTTP 抓取**【复核，已修复于当前主线】— 缓存目录锁只覆盖查找和淘汰。每个 URL 使用独立刷新锁，网络抓取不占全局锁。缓存采用 256 项上限与 LRU 淘汰。
- **P2-8 社交登录回调对每个垃圾请求写一条审计链并触发 webhook，无 IP 限流**【复核，已修复于当前主线】— 外围限流在 host 路由、CORS 和 handler 前拦截社交登录、SSO、SAML ACS/SLO/logout 回调与授权启动。每个入口使用独立 IP 桶，联邦入口的上限为每 IP 每分钟 120 次，并受 `MONACA_IP_RATE_LIMIT_PER_MINUTE` 进一步收紧。
- **P2-9 WeCom corpsecret / access_token 进入日志**【抽查，已修复于当前主线】— 社交登录（含 WeCom、Feishu、DingTalk）、MCP OAuth、MCP 代理和 hook 的 reqwest 错误在日志与错误响应中统一通过 `without_url()` 去掉请求 URL，避免查询串中的密钥和令牌泄露。
- **P2-10 组织角色对租户级身份表拥有完整 DML**【复核，已修复于当前主线】— `provision.rs` 曾把 `tenant.accounts`、`account_identifiers`、`credentials`、`sessions` 的完整 DML 授予每个 org role，并经 `ON ALL TABLES IN SCHEMA tenant` 授权迁移账本。org roles 现在对这些身份表、`organizations`、`agent_directory`、`revocation_log` 及 `_migrations`、`module_migrations` 均无表权限；组织成员查询先在自己的 org schema 读取成员 ID，再由 tenant pool 读取这些成员的邮箱。安全定义函数会校验 agent 注册和吊销 target 属于当前 SET ROLE 对应的组织。
- **P2-11 MCP 代理**【已关闭】— 调用方携带的 `x-monaca-*`、`forwarded`、`x-forwarded-*` 与 `Connection` 声明的 hop-by-hop headers 会被丢弃；`tools/call` 的非 2.0 JSON-RPC 请求会留下 denial 审计并被拒绝；upstream path traversal 会拒绝；response stream 有 4 MiB 上限；网关和进程内 demo MCP 只接受配置的根路径。MCP 方法现显式限制为初始化/通知、ping、`tools/list` 与 `tools/call`；未配置资源或 prompt 授权映射的方法在 worker 执行前拒绝，混合 batch 中的 tool call 也会记为 denial。
- **P2-12 生产接受 `http://` 的租户外连端点**【已修复于当前主线】— 所有租户控制的 HTTP 外连在发送前经过 `outbound::guard`，生产模式拒绝明文 HTTP；SSO、MCP、Webhook、Hook、邮件、短信、验证码、社交连接器和 JWKS 均在写入或请求时执行 HTTPS 与地址筛选。
- **P2-13 账号合并在评估租户侧拒绝条件之前就逐组织提交**【抽查，已修复于当前主线】— 合并现在先锁定 survivor/absorbed 的 tenant rows 并检查管理员升级和标识符冲突，再在同一事务中切换每个组织角色、迁移全部组织数据、更新 tenant rows 并写入审计事件；任一步失败都会回滚整个合并。
- **P2-14 其他**【抽查，部分已修复于当前主线】— 账号停用与删除已在租户事务内保护最后管理员；客户端 PATCH 已在同一事务写入 `jwks` 与 `backchannel_logout_uri`；限流配置现在要求 Full 权限并在配置、计数器清空和审计事件的同一事务中提交；组织角色可在 Write tier 定义与分配（`org_roles.rs:64-69, 217-222`），而租户角色与组要求 Full；工作负载断言现在必须带 `jti`，并在签名、issuer、audience、时间校验后通过 tenant 数据库原子消费 `(issuer,jti)`；CIBA `login_hint` 现在对未知/ malformed hint 返回不可审批、不可发牌的 pending decoy；密码重置现在先验证代码再查账号，且耗尽猜测仍返回统一验证码错误；普通密码登录也统一执行 Argon2 工作并返回相同错误；账号中心密码修改现在受独立 per-IP 限流，Argon2 信号量仍无排队上限（`account.rs:733-770`）；CSV 导出已对公式前缀加文本标记并有回归测试；自定义文本字段即使省略 `max_length` 也按 4096 字符上限校验，避免无限增长进入每个 token；`/metrics` 也挂在主监听器上（`routes.rs:1329-1335`，compose 未发布 8081，gateway 代理也不覆盖它，属纵深防御）；CLI `tenant create --admin-password`/`--admin-client-secret` 只能走 argv（`cli.rs:79-90`）。

### 资源泄漏
- **P2-15 限流拒绝指标以未认证的 `client_id` 作标签**【已修复于当前主线】— 限流层仍区分 tenant、client 和 IP，但拒绝指标不再保存请求自选的 client_id，攻击者只能增加已有的有限维度。
- **P2-16 `GET /v1/audit/verify` 把整条链读进内存**【复核，已修复于当前主线】— verifier 现在在 `REPEATABLE READ READ ONLY` 事务中按 128 行分页读取并增量校验，遇到首个破坏点立即停止，不再把整条链物化到进程内存。
- **P2-17 处理失败时 syslog 的 `write_all` 无超时**【已修复于当前主线】— Syslog TCP 写入现在有 3 秒超时，超时会断开连接、计数并让后续消息尝试重连；审计主链仍不依赖 syslog。
- **P2-22 网关 BFF**【抽查，部分已修复于当前主线】— cookie-authenticated POST/PATCH/PUT/DELETE 路由要求同源 `Origin` 或 `Sec-Fetch-Site`；同一会话的并行 refresh 由 SessionStorage 协调并只兑换一次；网络/5xx 暂时错误不会销毁会话；登出会调用上游 revoke endpoint 并删除本地会话；gateway 每分钟调用 `RevocationLog.prune()`，Web 回归测试已覆盖。BFF revocation SSE 现在有 60 秒读空闲超时，超时会取消读取并按退避策略重连。

### 性能
- **P2-18 每次 `tenant_pool()` 都先做两次控制库查询 + KEK 解封，再查缓存**【已修复于当前主线】— 租户池现在先按 `db_name` 查询本地缓存，只有未命中时才查询集群、解封 app DSN 并建立连接；热租户请求不再占用控制池连接或执行 KEK 操作。
- **P2-19 `GET /v1/me` 对租户内每个组织开一个事务**【复核】— `repo.rs:5669-5691` `account_orgs`；`delete_account`（`:4580-4632`）、`org_for_account`、`find_own_grant` 同形。
- **P2-20 无 `X-Monaca-Tenant` 头的 API key 请求扫描所有租户**【已修复并经 CI/E2E 验证】— 单租户部署仍允许省略租户头，多租户部署在任何租户数据库查询前直接要求 `X-Monaca-Tenant`，避免未认证请求触发跨租户扫描；`/v1` 外围同时有认证前 per-IP 限流。
- **P2-21 其他 N+1 / 无界读取**【抽查，部分已修复于当前主线】— 账号角色、客户端 URI metadata、Agent key 及 SCIM User externalId 改为页面级批量读取，SCIM Users/Groups 通过数据库 `LIMIT/OFFSET` 分页；客户端与 Agent 管理列表现在使用主键 keyset cursor，默认每页 50 条、最多 200 条，关联客户端 URI 与 Agent key 只为当前页批量读取。审计列表每次 `count(*)`；rewrap 全表 `fetch_all` 后逐行 UPDATE（`rewrap.rs:200-266`）；账户导出三份内存副本（`account_bulk.rs:936-1027`）；每次外连新建 `reqwest::Client`（`outbound.rs:128-137`）；大小写敏感租户的用户名登录走顺序扫描（`repo.rs:3322-3338`，仅 `lower(value)` 索引）。导入报告的永久无界增长已改为 90 天分批清理。

---

## 在途代码（module host / capability）专项

对工作区当前未提交改动的审查；TS 单测与 typecheck 在当前树上全绿（gateway 69、kernel 73、mcp 67，12 skip）。

- **M-1 [P2] 工具名走原型链查找：`constructor` 等触发未处理异常，`toString` 等通过守卫**【复核，已复现】— `packages/mcp/src/guard.ts` `scopeMap[tool]`、`apps/gateway/src/module-host.ts:338` `toolScopeMap?.[call.name ?? ""]`。用真实 `resourceGuard` 实测：`constructor`/`hasOwnProperty`/`__proto__` → `TypeError: required.every is not a function` → 500，且**没有审计记录**；`toString`/`valueOf` → `Object.prototype.toString.length === 0` 被当作「无需 scope 的已知工具」，以 `tool.invoked` 放行（200）；隔离路径上 `signModuleCapability` 因 scopes 含函数而抛错，请求 500 但审计已记为 invoked。修复：两处都改为 `Object.hasOwn(map, name)`。
- **M-2 [P2] worker 响应原样回传，包括 `Set-Cookie`**【复核】— `module-host.ts:355-362` `return await fetch(...)`。架构把模块代码视为不可信，但被攻破的 worker 可以在公共源上覆写 `__Host-monaca_session`（登出受害者，或把受害者切换到攻击者的会话）。修复：转发前剥离 `set-cookie`、`clear-site-data`。
- **M-3 [P2] RLS INSERT 策略对时钟偏差零容忍**【复核，静态推导】— `control_9.sql`：`expires_at <= now() + interval '30 seconds'`；网关写 `exp = floor(now_gw) + 30`（`module-host.ts` `forward`）。只要数据库时钟落后于网关时钟 δ，就有约 δ（秒）比例的 broker 调用违反策略 → `consume` 抛错 → 503，而审计已记 `tool.invoked`。worker 侧 `payload.exp > now + 30` 在 worker 时钟落后时同理。单机 compose 无偏差，多主机部署 10–100 ms 的 NTP 偏差即 1–10% 失败。修复：策略与校验各留几秒容差。
- **M-4 [P2] 网关没有请求体大小上限，MCP 守卫把整个 JSON 读进内存**【复核】— `index.ts` `Bun.serve({ fetch, hostname, port })` 未设 `maxRequestBodySize`（Bun 默认 128 MiB），`guard.ts` 第 4 步 `c.req.raw.clone().json()`；Rust 侧 axum 默认 2 MiB。已认证调用者可借此放大内存。修复：加 Hono `bodyLimit`（如 1 MiB）与 `maxRequestBodySize`。
- **M-5 [P2] 模块数据面 `select` 没有 LIMIT**【复核】— `module-db.ts` `request()`：`SELECT ... FROM t WHERE ... ORDER BY 1`，结果全量进入内存再 JSON 序列化发给 worker。修复：`databasePermissions` 强制有界 `limit`。
- **M-6 [P3] 池缓存淘汰时关闭正在使用的池**— `module-db.ts` `tenantPool` 淘汰后 `void evicted.close()`，持有该池引用的在途请求会失败（仅在超过 `poolCache` 个租户库时出现）。
- **M-7 [P3] `migrate` 在生产缺少 `MONACA_GATEWAY_DB_PASSWORD` 时只告警并跳过 `monaca_gateway` 角色**（`bootstrap.rs:241-251`），网关要到启动时 `ready()` 才失败。

---

## P3（摘要）

CLI 密钥走 argv（已列 P2-14）；网关静态响应无 `X-Content-Type-Options`/CSP/`Referrer-Policy`（`static.ts:74-82`，且对外提供 `.map`）；每次读会话都 `UPDATE` 整行（`sessions.ts:362-371`）；`GET /bff/login` 无限流，每次插入一行 10 分钟的 ticket；吊销 SSE 流无读超时，干净关闭又把退避重置为 250 ms；生产环境的 `monaca_login` cookie 没有 `__Host-` 前缀（`bff.ts:253`）；会话密文无 AAD，pretty 日志格式不转义字符串值（`/bff/callback?error=%0A…` 可伪造日志行）；syslog UDP 明文外发含 PII 的完整审计事件；第三方 Action 全部用浮动 tag 而非 commit SHA（`deploy-dev.yml` 持有部署私钥与完整 `.env`）；迁移运行器无 `pg_advisory_xact_lock`；provisioner 失败的 job 无退避、无上限地立即重试（`crates/monaca-provisioner/src/main.rs:36-90`）【复核】；`ALTER ROLE ... PASSWORD` 在每次 `migrate`/job 重试时都重置共享登录密码；租户可无限创建组织（每个都是集群级 role + schema）；`@monaca/node` JWKS 缓存在未知 `kid` 时不刷新（轮换后最长 10 分钟登录失败）；auth-ui 每次击键把邮箱放进 GET 查询串；`terms_url`/`privacy_url` 未经 http(s) 过滤直接进 `href`；CIBA 待批准列表 N+1；RFC 7009 吊销不校验 token 归属；SCIM 组写非原子。

---

## 建议顺序

1. **立即**：P0-1（三处修复）→ P1-1 → P1-4（同一根因：公开客户端 + `client_credentials` + `monaca:admin` 的组合）→ P1-11（网关代理路径，三行改动）。
2. 本周：P1-2、P1-3、P1-5、P1-6、P1-9、P2-2（rewrap 列表，否则下一次 KEK 轮换就是事故）。
3. 在途 module host 合入前：M-1、M-2、M-4。
4. 第二批里建议尽早处理：P2-24（网关 JWKS 卡死，几行）、P2-25（poller 泄漏）、P2-23（审计链 seq）、P2-26（生产代理配置）。
5. 其余 P2 按类处理：表清理（P2-5）统一做成写入时的过期清理；出站策略（P2-6、P2-12）统一走 `outbound::guard`。

## 已检查且未见问题（摘录）

`redirect_uri` 精确匹配、PKCE S256 强制、授权码单次消费、`private_key_jwt`/DPoP 的 `jti` 重放记录、`SET LOCAL` 事务级隔离、SQL 标识符全部 `quote_ident` + 严格语法、`outbound::guard` 的地址归一化与 pin、Webhook 签名与重试上限、Argon2 的 `spawn_blocking` 并发上限、密码重置码的哈希存储与尝试上限、SAML 预扫描与断言单次消费、LDAP filter 转义与帧大小上限、SCIM 每条路由的认证与租户范围校验、批量导入的单事务与行数上限、deploy 脚本的 `set -euo pipefail` 与引用、workflow 无 `pull_request_target` 与脚本注入。

## 分片覆盖

Token/Authorize、Management、Federation、SCIM/Accounts、Store core、Store provisioning、Outbound、Server ops、Gateway BFF、Frontend/SDK、Perimeter、Crypto/Core 十二个分片全部返回。最后两个分片的结果如下。

## 第二批（Perimeter、Crypto/Core）

### 安全 / 可用性
- **P2-23 审计链用 IDENTITY 序列，任何一次 append 后回滚都会留下永久的 `seq_gap`**【复核，已修复于当前主线】— `org.sql`、`tenant.sql` 移除 identity 默认值，`audit_append` 在锁定链头后写入 `head.seq + 1`，回滚会同时回滚事件和链头。
- **P2-24 网关 JWKS 同步在任一租户停用后永久卡死**【复核，已修复于当前主线】— 网关调用 N-API `removeKeys(issuer)` 清理密钥，清理失败会单独记录并继续处理其他 issuer。
- **P2-25 吊销流 poller 任务在客户端断开后泄漏**【复核，已修复于当前主线】— poll、错误发送和间隔等待均监听 `tx.closed()`；发送失败立即结束任务。
- **P2-26 生产拓扑下 per-IP 限流可能退化成全站共用一个桶**【抽查，已修复于当前主线】— 生产绑定非 loopback 且 `MONACA_TRUSTED_PROXY_CIDRS` 为空时拒绝启动，租户级认证默认限额至少为 per-IP 限额的 20 倍；部署脚本要求可信代理配置。
- **P2-27 `/v1/*` 与 `/readyz` 没有认证前的限流**【抽查，已修复于当前主线】— router 外围在 management 认证和 readiness 数据库探测前按 client IP 限流，`/v1` 与 `/readyz` 使用独立桶。
- **P2-28 CORS 中间件对每个带 `Origin` 的 `/t/*` 请求做两次不缓存的 DB 查询**【抽查，已修复于当前主线】— 租户 origin 集合按租户缓存并在 client 变更时失效，host gate 在 CORS 之前执行。
- **P2-29 短信端点：按攻击者给的手机号建计数行且每次都入队一条计费短信**【抽查，已修复于当前主线】— 号码冷却之外，短信发送通过原子租户级日预算和 per-IP 层共同限制。
- **P2-30 自定义域名的 `pending`/`revoked` 记录永不过期，且阻塞其他租户**【抽查，已修复于当前主线】— pending 认领 7 天、revoked 记录 30 天后可原子替换，后台清理过期记录。
- **P2-31 一次 DNS 解析错误会让全部自定义域名降级 24 小时**【抽查，已修复于当前主线】— 临时解析错误不改变状态，连续 3 次权威 DNS 不匹配才降级 serving binding。
- **P2-2 补充**：KEK 轮换漏列的后果还包括 `fail_open` hook 在密钥打不开时被无密钥调用（`hooks.rs:180-182` 对 `open_tenant_id(...).ok()` 后继续），属静默降级。`scripts/verify-kek-rotation.ts` 覆盖签名密钥、TOTP、恢复码、邮件/社交连接器、webhook、CAPTCHA 和社交状态等代表列，但仍不是对每个密封列的运行时轮换演练；`password_history.secret_enc` 保存的是 Argon2 PHC 哈希，不属于密封列。

### P3（第二批）
- 登录账号枚举【密码登录、重置验证码耗尽、CIBA hint 路径已修复】— 未知、停用、无密码和锁定账号现在都执行一次 Argon2 工作并统一回答 `401 MONACA_INVALID_CREDENTIALS`；密码重置在校验代码和猜测次数之后才查账号，耗尽路径统一回答 `401 MONACA_INVALID_VERIFICATION_CODE`；CIBA 未知 hint 使用不可审批的 decoy，初始响应、pending poll 和 expiry 与真实请求一致。
- `GET …/audit/verify?from=N` 的后缀验证现在读取第 N-1 行的存储哈希作为锚点；从 1 开始仍使用 genesis。纯验证器测试覆盖有锚点和缺失锚点，server 数据库回归测试检查从 65 开始的 130 行链。
- **TOTP 登录验证不记录已使用的时间步，同一验证码可在 ±1 步窗口内重放**【已修复并经 E2E 验证】— `tenant.credentials.last_totp_step` 原子推进并拒绝已消费或更旧的计数，MFA TOTP 登录路径覆盖首次使用、并发重放与时钟偏差窗口；注册证明不消费登录计数。E2E 已通过普通 MFA、可信设备策略、强制 MFA 和跨重启流程。
- 【已修复】`verify_jws` 要求 JWS header 的 `typ` 与调用方预期完全相同；WebAuthn 注册和断言都要求 UP 标志；Argon2 环境参数设置了 memory、iteration、parallelism 下限。WebAuthn 注册断言不检查 UP 标志与无 Argon2 下限这两项旧结论已过期。
- 仍需处理的低优先级项包括密码与客户端密钥验证共享最多 4 个 Argon2 并发许可但等待队列没有上限（`password.rs:102-133`），以及 Cedar 策略集每次判定解析两遍（`cedar.rs:48-53`）。恢复码新发放现在由 tenant DEK 加密并纳入 KEK rewrap；旧的无盐 SHA-256 行仍能使用，直到用户重新生成恢复码。CIBA 待批准列表已改为按当前页批量读取 client rows。
- 生产配置仍有运维约束：`MONACA_INTERNAL_CLIENT_CERT_SHA256` 为空时会关闭证书钉扎，部署应按 R11-05 配置 sidecar 指纹；`MONACA_KEK=1111…11` 与 `MONACA_IP_RATE_LIMIT_PER_MINUTE=0` 已在当前主线拒绝，`0.0.0.0/0` 的可信代理也已拒绝。
- `custom_host_gate` 实际在 CORS 层之内（`routes.rs:221-247`），与注释相反；指标以原始路径段作 `tenant` 标签（`metrics.rs:509-516`）；网关代理删除 `Host`，使自定义域名在「网关作边缘」的拓扑下不可达（`proxy.ts:17-29`）。BFF 临时登录 cookie 已在生产使用 `__Host-monaca_login`，与 session cookie 一样要求 Secure/Path=/；静态文件现在返回 `X-Content-Type-Options: nosniff` 和严格 Referrer-Policy；Node OIDC adapter 在 `ERR_JWKS_NO_MATCHING_KEY` 时会立即刷新 JWKS 并重试一次。

## 主线修复状态更新（2026-12-16）

第一批 P0、P1 的修复已合入主线。P2-1、P2-2、P2-3、P2-4、P2-6 至 P2-10、P2-12、P2-13、P2-16 和第二批 P2-23 至 P2-31 也已完成实现。导入幂等记录现在有 90 天保留期，MCP 嵌套 REST 子路径在入口拒绝，BFF revocation SSE 也设置了读空闲超时。

本次补上 P2-14 中停用最后一个租户管理员的路径。账号停用与删除在租户数据库事务内共享 advisory lock，并检查仍活跃的管理员数量，因此并发操作也不能同时移除最后一个管理员。CLI 管理员降级继续保留原有 owner override 语义。`/metrics` 限流拒绝序列不再保留请求自选的 client_id 标签。P2-14 的其余子项仍按上文记录跟进。

Rust 数据库回归测试覆盖最后管理员停用、删除及两个并发停用请求，也覆盖 TOTP 时间步的单次、旧步拒绝与正常步进。主线 Rust 测试、格式、Clippy、Linux/Windows 构建、codegen、WASM、benchmark 和 E2E 均已通过。

### 复核补充（2026-12-16）

当前源码复核确认以下审计项已经由后续主线实现关闭：P2-1 的客户端事务边界、P2-3 的 device/CIBA 发牌权限复核、P2-4 的 refresh 组织成员与 scope 复核、P2-12 的生产 HTTPS 外连、P2-14 的最后管理员保护、P2-15 的限流指标标签、P2-17 的 Syslog TCP 写超时，以及客户端 PATCH 的 JWKS/back-channel logout 持久化。

仍需单独排期的项目包括 P2-21 中全表 rewrap/export 和 N+1，以及 P3 中的运维和前端细节。导入报告保留期限、MCP transport 方法与根路径、密码登录、密码重置和 CIBA hint 枚举、BFF SSE 读取超时、客户端/Agent 列表分页、BFF 生产登录 cookie 和静态响应安全头已在当前主线处理。
