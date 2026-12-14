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
- **P2-2 KEK 轮换后 rewrap 未覆盖的密封列将永久不可读**【复核】— `crates/monaca-server/src/rewrap.rs:39-86` 的 `TENANT_COLUMNS` 只有 9 列。以下列同样用 `state.tenant_dek` 密封（DEK = HKDF(KEK, tenant)，`keys.rs:178`）却不在列表：`tenant.saml_sp_keys.private_enc`（`saml_keys.rs:130`）、`tenant.audit_checkpoint_keys.private_enc`（`audit_checkpoint.rs:86`）、`tenant.mcp_upstream_tokens.access_token_enc/refresh_token_enc`、`tenant.mcp_oauth_states.code_verifier_enc`、`mcp_servers` 的密封列（`mcp_servers.rs:427`、`mcp_connect.rs:118,345`）、LDAP bind 密码（`ldap.rs:1973,2082`，`tenant_74.sql`）、hooks 密钥（`hooks.rs:496`）、邮件连接器密钥（`email_connector.rs:394`）、`password_history.secret_enc`、`sso_states.code_verifier_enc`。按 §10.7 执行「rewrap 成功 → 移除旧 KEK」后 SAML 登录、checkpoint 签名、MCP 上游连接全部失效。修复：补全列表，并加一个从迁移文件里 grep `_enc bytea` 对照列表的测试。
- **P2-3 Device 与 CIBA 两条发牌路径跳过 `client_allows_account` / `check_scope_grants`**【复核】— 这两个函数只在 `protocol.rs:416,508,1156,1402,3887,3904,5007` 被调用，`device.rs`、`ciba.rs` 没有。被应用允许列表排除或缺少角色范围的用户，批准 device/CIBA 后仍拿到请求的 scope。
- **P2-4 Refresh 不再复核组织成员资格与角色范围**【抽查】— `protocol.rs:5005-5045` 只重算 allowlist 与 `monaca:admin`。被移出组织或被收回角色的账号可持续轮换带原 `org`/`scope` 的 token 直到 refresh TTL。
- **P2-5 未认证请求驱动、永不清理的表增长**【复核】— `tenant.rate_limit_counters`（`repo.rs:9089-9115`，bucket key 含调用者提供的邮箱/手机号，无条件创建；`client_id` 仅在租户配置了 per-client 限额时才建行；唯一的删除是手动的 `reset_rate_limit_counters`）、`verification_codes`、`outbox`、`sso_states`、`social_states`、`saml_states/saml_assertions`、`auth_codes`、`par_requests`、`device_authorizations`、`ciba_requests`、`webhook_deliveries`（保存完整 payload）、`revoked_access_tokens`、`import_jobs`。全仓库只有 `interactions`、`dpop_replays`、`client_assertion_replays`、`auth_ip_rate_buckets` 有清理。`password_forgot`（`protocol.rs:2796`）连 `ClientIp` 提取器都没有，每请求一封邮件。
- **P2-6 LDAP 连接器绕过出站地址策略**【复核】— `ldap.rs:866-878` 直接 `TcpStream::connect((host, port))`，不经 `outbound::guard`；租户管理员可用 `ldaps://10.0.0.5:6379` 之类做内网端口探测。邮件 SMTP 连接器同样（`email_connector.rs:254-257`、`delivery.rs:286-288` `builder_dangerous`）【抽查】。
- **P2-7 全局 JWKS 互斥锁跨越 DNS + HTTP 抓取**【复核】— `state.rs:504-560`：`self.jwks_cache.lock().await` 一直持有到 10 秒抓取与 JSON 解析结束；`jwks_uri` 来自租户配置的 IdP 发现文档。一个租户的慢/黑洞 JWKS 端点会让所有租户的 Google/OIDC/工作负载登录排队；缓存 Map 无上限、无淘汰。
- **P2-8 社交登录回调对每个垃圾请求写一条审计链并触发 webhook，无 IP 限流**【复核】— `social.rs:739-770` 五处 `audit_failed(... "state_invalid")` 在任何凭证检查之前执行；`social.rs`/`sso.rs`/`saml.rs` 均不调用 `enforce_ip_rate_limit`。
- **P2-9 WeCom corpsecret / access_token 进入日志**【抽查】— `china_social.rs:326-338, 363-374, 412-424`：密钥放在查询串，失败时 `tracing::warn!(%err, ...)`；reqwest 的 `Error` Display 带完整 URL。同文件微信路径已用 `map_err(|_| ...)` 规避。`mcp_proxy.rs:457-462`、`mcp_connect.rs:446-452`、`hooks.rs:345` 把同类错误文本返回给调用方【抽查】。
- **P2-10 组织角色对租户级身份表拥有完整 DML**【复核】— `provision.rs:812-822`：`GRANT SELECT, INSERT, UPDATE, DELETE ON tenant.accounts, tenant.account_identifiers, tenant.credentials, tenant.sessions TO <org role>`。威胁模型 §3.3 把每组织角色当作「漏写 `org_id` 过滤」的防线，但对这些表它不比 app 登录多任何限制。`ON ALL TABLES IN SCHEMA tenant`（`provision.rs:453-456`）还把 `_migrations`、`module_migrations` 账本一并授权【抽查】。
- **P2-11 MCP 代理**【抽查】— (a) `mcp_proxy.rs:165-169`：`tools/call` 但 `jsonrpc != "2.0"` 的条目不进入授权/审计，原样转发（上游是否执行取决于其解析器，Python SDK 会默认补齐）；(b) `mcp_proxy.rs:439-452`：调用方的 `x-monaca-*`、`forwarded`、静态头名先被转发，代理自己的值以 append 方式追加；(c) `mcp_proxy.rs:416-423`：`{ *path }` 中的 `..` 可逃出配置的上游 base path，非 JSON-RPC 的方法/路径带凭证转发且不审计，响应 `bytes()` 全量缓冲无上限。
- **P2-12 生产接受 `http://` 的租户外连端点**【抽查】— `authorize.rs:353-361`、`outbound.rs:96-98`：webhook、hook、MCP 上游、SSO `token_url`/`issuer`、邮件/短信连接器在生产可用明文 HTTP，承载验证码、client_secret、 bearer token。
- **P2-13 账号合并在评估租户侧拒绝条件之前就逐组织提交**【抽查】— `account_merge.rs:48-82` 先对每个 org 提交 `merge_account_in_org`，之后 `merge_accounts`（`repo.rs:7768-7874`）才检查 `WouldEscalate`/`IdentifierCollision` 并返回 400。
- **P2-14 其他**【抽查】— `PATCH /v1/accounts/{id}` `state=disabled` 绕过 last-admin 守卫（`management.rs:1136-1156`）；`PATCH /v1/clients/{id}` 静默丢弃 `jwks` 与 `backchannel_logout_uri`（`clients.rs:469-502`，赋值发生在 `update_client` 之后）；`PATCH /v1/rate-limits` 不写审计且可把 token/authorize 限额调到 1,000,000；组织角色可在 Write tier 定义与分配（`org_roles.rs:64-69, 217-222`），而租户角色与组要求 Full；工作负载信任只绑定 `(iss, aud)` 且断言无 `jti` 重放保护（`protocol.rs:5415-5505`，ADR-0009 的设计，但对共享 issuer 等于把 grant 交给该平台上任何工作负载）；账号枚举 oracle（CIBA `login_hint` 400 vs 200、密码重置第 6 次 429 vs 400、锁定响应）；修改密码无限流，且 Argon2 信号量（默认 4 个许可）无排队上限（`account.rs:733-770`）；CSV 导出公式注入（`account_bulk.rs:197-203`）；自定义字段 `max_length` 为空时无上限且整段进入每个 token（`custom_fields.rs:340-352`，与 `tenant_72.sql:45-47` 的注释相反）；`/metrics` 也挂在主监听器上（`routes.rs:1329-1335`，compose 未发布 8081，gateway 代理也不覆盖它，属纵深防御）；CLI `tenant create --admin-password`/`--admin-client-secret` 只能走 argv（`cli.rs:79-90`）。

### 资源泄漏
- **P2-15 限流拒绝指标以未认证的 `client_id` 作标签**【复核】— `metrics.rs:204-222`、`state.rs:246-256`：上限 4096，但淘汰是 `keys().next()`（任意项），攻击者轮换 id 会挤掉合法序列并撑大 `/metrics`。
- **P2-16 `GET /v1/audit/verify` 把整条链读进内存**【复核】— `repo.rs:9518-9537` `to.unwrap_or(head.seq)`，处理器（`management.rs:4231-4237`）不设上限；导出路径有 5000 上限，这里没有。
- **P2-17 处理失败时 syslog 的 `write_all` 无超时**【抽查】— `syslog.rs:119-150`：对端停止读取时写阻塞，队列满 512 后审计的 syslog 副本持续丢失。
- **P2-22 网关 BFF**【抽查】— (a) `bff.ts:196-214`：access token 进入 30 秒窗口后，并行的 `/bff/api/*` 请求各自拿同一个 refresh token 去换，服务端的重用检测（P1-5）会吊销整族，网关随即 `sessions.destroy`；`tokenRequest` 在超时/网络错误时返回 `status: 0`，同样删会话——正常使用中被登出。(b) `bff.ts:316-332`：登出只删网关会话，不调用 `POST /t/{tenant}/oauth2/revoke`，refresh token 在其整个寿命内（默认 30 天）仍可用。(c) `/bff/*` 的状态变更路由只有 `SameSite=Lax`，没有 `Origin`/`Sec-Fetch-Site`/CSRF token 校验。(d) `RevocationLog.prune()`（`packages/mcp/src/revocation.ts:200`）在全部源码中无调用方，SSE 收到的每条吊销事件永久驻留内存。

### 性能
- **P2-18 每次 `tenant_pool()` 都先做两次控制库查询 + KEK 解封，再查缓存**【复核】— `lib.rs:572-626`：`SELECT cluster_id FROM tenants`、`SELECT app_dsn_enc FROM clusters`、`open_any` 全在 `cached_pool` 之前；约 300 处调用点。控制池只有 `tenant_pool_size.max(2)`（默认 5）个连接，成为全请求路径的吞吐上限；`pool_stats` 把这些算作缓存命中，`/metrics` 看不到成本。修复：先按 `db_name` 查缓存，未命中时在 `connect` 闭包内再解析 DSN。
- **P2-19 `GET /v1/me` 对租户内每个组织开一个事务**【复核】— `repo.rs:5669-5691` `account_orgs`；`delete_account`（`:4580-4632`）、`org_for_account`、`find_own_grant` 同形。
- **P2-20 无 `X-Monaca-Tenant` 头的 API key 请求扫描所有租户**【复核】— `api_keys.rs:318-340`：每个活跃租户一次 `tenant_pool` + 一次查询，未认证即可触发，无 IP 限流。
- **P2-21 其他 N+1 / 无界读取**【抽查】— `list_accounts` 每行一次 `account_roles`（`management.rs:905-912`）；`list_clients` 每客户端三次查询且无分页；`list_agents` 每 agent 一次 `agent_keys`；SCIM `GET /Users` 每行一次 `scim_external_id`，`GET /Groups` 无 LIMIT；审计列表每次 `count(*)`；rewrap 全表 `fetch_all` 后逐行 UPDATE（`rewrap.rs:200-266`）；账户导出三份内存副本（`account_bulk.rs:936-1027`）；每次外连新建 `reqwest::Client`（`outbound.rs:128-137`）；大小写敏感租户的用户名登录走顺序扫描（`repo.rs:3322-3338`，仅 `lower(value)` 索引）。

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
- **P2-23 审计链用 IDENTITY 序列，任何一次 append 后回滚都会留下永久的 `seq_gap`**【复核】— `org.sql:72`、`tenant.sql:131`：`seq bigint GENERATED ALWAYS AS IDENTITY`；`repo.rs:9265-9301` 的 `audit_append` 不显式给 seq；`monaca-audit/src/verify.rs:136-150` 遇到 `seq != expected` 即报 `SeqGap`、`valid:false`。调用方事务在 append 之后回滚（提交失败、死锁、部署时进程被杀）就烧掉一个序列值，此后 `/v1/orgs/{org}/audit/verify` 与 `audit verify` 永远失败，且与删行无法区分。修复：`seq = head.seq + 1`（head 已 `FOR UPDATE`），去掉 `GENERATED ALWAYS`。
- **P2-24 网关 JWKS 同步在任一租户停用后永久卡死**【复核】— `apps/gateway/src/jwks.ts:135-141`：对离开活跃列表的 issuer 调 `verifier.setKeys(issuer, {"keys":[]})`，而 `monaca-core/src/jwks.rs:122-127` 对空集合返回 `JwksInvalid` → 抛错 → `statuses.delete` 不执行 → 每个周期在同一处抛错，后续 `load(tenant)`、`setKnownIssuers`、`onTenantsChanged` 都不再运行。之后密钥轮换与新租户对 MCP 守卫一律验签失败，直到网关重启。修复：napi 提供 `removeKeys(issuer)`，并把清理循环包在单独的 try 里。
- **P2-25 吊销流 poller 任务在客户端断开后泄漏**【复核】— `crates/monaca-server/src/revocations.rs:99-155`：`tokio::spawn` 的循环只在 `for row in &rows` 里的 `tx.send` 失败时退出；安静租户每次轮询 0 行，断开后任务永远每秒执行一次 `revocations_since`。错误分支 `let _ = tx.send(...)` 丢弃结果并 `continue`，读持续失败时同样永不退出。网关每次重连（`revocation-stream.ts` 遇 `event: error` 即抛出并退避重连）都会多泄漏一个。修复：每轮 `select!` 监听 `tx.closed()`；错误分支把发送失败当作退出。
- **P2-26 生产拓扑下 per-IP 限流可能退化成全站共用一个桶**【抽查】— `config.rs:283-301`：生产环境 `MONACA_TRUSTED_PROXY_CIDRS` 为空只告警；`client_ip.rs:83-93` 此时把网关容器的地址当作每个客户端的地址 → `authorize`/`token`/`interaction`/`sms` 全站合计 600 次/分钟。`remote-deploy.sh` 与 `compose.dev.yml` 都没有要求该变量。另外租户级默认限额（600/分钟）等于单个 IP 的限额，一个 IP 就能锁死一个租户的登录。修复：非 loopback 绑定且可信代理列表为空时拒绝启动；租户级默认至少是 per-IP 的 20 倍。
- **P2-27 `/v1/*` 与 `/readyz` 没有认证前的限流**【抽查】— `management.rs:290-340`：伪造的 bearer 在验签之前就触发 `tenant_by_id`（控制库）与 `jwks_signing_keys`（租户库，无密钥的租户还会顺带生成一把）；`routes.rs` 的 `management_routes` 没有限流层，nginx 也没有 `limit_req`。
- **P2-28 CORS 中间件对每个带 `Origin` 的 `/t/*` 请求做两次不缓存的 DB 查询**【抽查】— `cors.rs:34-62`、`repo.rs:7157-7170`：`state.tenant()` + `tenant_cors_origins`（unnest 全部客户端的 origin），位于 host gate 与限流之前；一个 `OPTIONS` 预检即可触发。修复：按租户缓存 origin 集合（客户端写入时失效），并把 CORS 层放到 host gate 之内。
- **P2-29 短信端点：按攻击者给的手机号建计数行且每次都入队一条计费短信**【抽查】— `sms.rs:53-115`：`POST /t/{tenant}/verification/sms` 无账号、无 interaction、无 captcha，只有 per-IP 层；每个新号码各插一行 `rate_limit_counters` 与 `verification_codes`（明文号码）并发一条真实短信。修复：加租户级日发送预算与租户级计数层。
- **P2-30 自定义域名的 `pending`/`revoked` 记录永不过期，且阻塞其他租户**【抽查】— `domains.rs:326-350`、`store/src/domains.rs:135-150, 199-220`：`UNIQUE(host)` + 创建时不要求 DNS 证明 + 无每租户上限 → 任一租户可先把 `login.<别家>.com` 占为 pending，真正的所有者永远 409。修复：只有 `verified` 才保留名字，pending 几天后过期。
- **P2-31 一次 DNS 解析错误会让全部自定义域名降级 24 小时**【抽查】— `domains.rs:717-748, 885-913`：`recheck_one` 把解析出错与记录不存在同等对待，直接把 `verified/active` 置为 `degraded`（停止服务）；下次自动复查在 `MONACA_DOMAIN_RECHECK_SECS`（默认 86400）之后。修复：解析错误跳过状态变更，并要求连续 N 次失败。
- **P2-2 补充**：KEK 轮换漏列的后果还包括 `fail_open` hook 在密钥打不开时被无密钥调用（`hooks.rs:180-182` 对 `open_tenant_id(...).ok()` 后继续），属静默降级。`scripts/verify-kek-rotation.ts` 只覆盖最初的 7 列，CI 不会发现。

### P3（第二批）
- 登录是账号枚举 oracle：只有真实账号才计失败次数并跑 Argon2（`protocol.rs:826-850, 874-889`），锁定响应与延迟都和未知账号不同。
- `GET …/audit/verify?from=N`（N>1）总是 `prev_hash_mismatch`（`verify.rs:131-158` 用 GENESIS 而不是第 N-1 行的哈希作锚）。
- TOTP 验证不记录已使用的时间步，同一验证码在 ±1 步窗口内可重放（`totp.rs:54-65`、`protocol.rs:1182-1197`）。
- `verify_jws` 不要求 `typ` 头存在（`jws.rs:202-208`）。
- WebAuthn 注册断言不检查 UP 标志（`webauthn.rs:80-118`）；备用码是无盐 SHA-256（`secret.rs:44-46`）；Argon2 参数没有下限，客户端密钥校验与密码共用 4 个许可（`password.rs:102-133`）；Cedar 策略集每次判定解析两遍（`cedar.rs:48-53`）。
- 生产配置缺项：接受 `MONACA_KEK=1111…11`、全空白的 `MONACA_INTERNAL_CLIENT_CERT_SHA256`（pin 被关）、`MONACA_IP_RATE_LIMIT_PER_MINUTE=0`、`0.0.0.0/0` 的可信代理（`config.rs:262-320`）。
- `custom_host_gate` 实际在 CORS 层之内（`routes.rs:221-247`），与注释相反；指标以原始路径段作 `tenant` 标签（`metrics.rs:509-516`）；网关代理删除 `Host`，使自定义域名在「网关作边缘」的拓扑下不可达（`proxy.ts:17-29`）。
