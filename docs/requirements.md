# Monaca 需求文档：面向通用统一认证基座

> **状态**：草案 v1（2026-11-27），供讨论与排期，不构成实施授权。批准后应转化为 roadmap 批次与契约（`docs/contracts/m0.md`）变更，并走 `docs/adr/` 记录定位级决策。
> **证据基线**：本文所有"现状"结论来自 2026-11-27 的代码盘点，关键论断经直接 grep 仲裁；文中 `file:line` 均为实测。文档与代码冲突时以代码为准，漂移本身列为需求（R13 域）。
> **文档关系**：`docs/architecture.md` 是 M0–M4 权威计划；`docs/roadmap.md` 是 M0 后硬化记录（批次 A–M、角色模型、控制台、SAML SP 均已完成）。本文回答：距离"完整的通用统一认证基座"还缺什么、按什么顺序补。
>
> **计数口径**：状态列写「已实现」或「已关闭」的行计入完成数；写「部分实现」的行不计入，即使其验收列已满足。当前 **66/77 已实现，无部分实现行。**用两种措辞是因为早期批次用「已实现」、后期批次用「已关闭」；两种都表示该行的工作已交付并验证，不是状态强弱之分。

> **这个数字是数出来的，不是写的。** 复核时页头还写着 63，而按上面的口径逐行统计是 64——差的那一行是 R13-02（roadmap 里「SAML SLO 未实现」的说法已更正，代码中双绑定 SLO 与 SP 发起的登出都在 `saml.rs`）。页头的数字如果没人重数，它迟早会说谎；重数的方法是逐行扫「已实现 / 已关闭」，见 `scripts/probes/README.md` 里的台账复核一行。

---

## 1. 背景与目标

### 1.1 当前定位

已批准架构将 Monaca 定义为三者合一的全栈 IAM：**协议引擎**（OIDC/OAuth 2.1）、**开发者平台**（SDK、托管登录页、控制台）、**agent 原生授权层**（委托链、权限衰减、审批、审计取证）。代码实际进度已远超 README 的"M0"表述：roadmap 批次 A–M 与 SAML SP 联邦均已落地。

### 1.2 目标定位："通用统一认证基座"

"通用"意味着不预设接入方形态，能作为一个组织（或多租户 SaaS）的**唯一身份权威**，覆盖：

1. **协议通用**：现代协议（OIDC/OAuth 2.1 全家桶）+ 存量协议（SAML IdP、LDAP/AD、CAS）都能接；
2. **身份源通用**：自有目录 + 上游企业 IdP 联邦 + 目录同步（SCIM/LDAP）+ 社交登录（含中国生态）；
3. **认证方式通用**：密码、passkey、TOTP、短信、邮箱链接，含 step-up 与自适应策略；
4. **授权通用**：从 OAuth scope 到资源实例级 RBAC/ABAC；
5. **接入通用**：第三方开发者可自助注册客户端、拿 SDK、看文档完成接入，不依赖平台管理员手工操作；
6. **运维通用**：可 HA、可备份恢复、可观测、可合规审计，能过企业采购的安全审查。

### 1.3 成功判据（可度量）

- 一个从未接触过 Monaca 的开发者，**不经过平台管理员**，能自助完成客户端注册 → 集成 SDK → 用户登录 → 吊销的全流程；
- 一个只有 AD/LDAP 或只支持 SAML 的存量系统，能把 Monaca 当唯一登录入口；
- 国内场景下，用户能用手机号 + 短信验证码 / 微信扫码完成登录；
- 通过 OpenID Foundation Basic/Config OP 一致性认证；
- 任一实例宕机不丢在途登录、不丢审计；RPO/RTO 有实测数字且可配置到分钟级。

---

## 2. 现状基线（代码实证）

### 2.1 规模数字（实测）

| 指标 | 数值 | 来源 |
|---|---|---|
| OpenAPI 路径 | 182（251 个操作） | `spec/openapi.json`，2026-12-04 重测 |
| 事件 schema | 109 | `spec/events/`（目录计数，2026-12-04 重测） |
| 端到端验收步 | 80 | `scripts/e2e/skeleton.ts:42` ACCEPTANCE_STEPS |
| 控制台路由 | 21 | `apps/console/src/router.ts` |
| Rust crate | 11 | `crates/monaca-*` |

### 2.2 已实现能力矩阵

| 域 | 已实现 | 证据 |
|---|---|---|
| OIDC/OAuth 协议 | code+PKCE(强制 S256)、refresh 轮换+家族重用检测、client_credentials、private_key_jwt、RAR、PAR、DPoP(含 DB 防重放)、内省、吊销、userinfo、双 discovery、JWKS、RP-Initiated Logout | `crates/monaca-server/src/routes.rs:173-179`；`crates/monaca-oidc/src/dpop.rs`；`crates/monaca-store/src/repo.rs:5640` |
| 认证方式 | Argon2id 密码、TOTP、passkey(主认证+MFA)、邮箱验证码登录、登录链接(sign_in_link)、恢复码(backup codes)、记住设备/可信设备、密码重置、注册/换邮箱验证 | `crates/monaca-server/src/protocol.rs:539,793,1917,1988,2116` |
| 账户安全 | 密码强度策略、登录失败锁定、CAPTCHA 四家(turnstile/recaptcha/hcaptcha/cap)、账户枚举统一应答、租户/客户端/IP 三层限流 | `crates/monaca-store/src/repo.rs:1638`；`crates/monaca-server/src/captcha.rs:37-39,94` |
| 社交登录 | github/google/generic 三种 preset，三种 link_policy，绑定/确认/解绑；Google id_token 完整验签(防算法混淆) | `crates/monaca-server/src/social.rs:83,90,1909`；roadmap 批次 E |
| 企业联邦 | OIDC 上游 IdP(邮箱域名归属)、SAML SP(XML-DSig、防包装、DB 防重放、**SLO 双绑定已实现**)；拒 IdP-initiated | `crates/monaca-server/src/saml.rs:343,366`；`routes.rs:342-347` |
| Agent 授权 | 单跳委托(private_key_jwt+RAR)、scope 单调衰减、嵌套 act、MCP guard(fail-closed)、组织审计链 | `crates/monaca-agent/src/lib.rs`；`packages/mcp/src/guard.ts` |
| 管理面 | /v1 全资源族(accounts/roles/sessions/clients/orgs/connectors/sso/saml/rate-limits/usage/tenant/tenant-domains/webhooks/templates/resources/sign-in-experience/me/audit)、三层管理角色(read/write/admin)、租户生命周期 CLI、配额 | `crates/monaca-server/src/routes.rs:1001-1263`；roadmap 角色模型/批次 I/M |
| 审计 | 租户+组织双哈希链、链校验、/v1/audit 过滤器与分页、86 种事件 | `crates/monaca-store/migrations/tenant.sql`、`org.sql`；roadmap 批次 L |
| 通知 | email(http/smtp 含 TLS 不降级)、sms(http/twilio)、outbox 指数退避、en/zh-cn 模板+按 locale 覆盖 | `crates/monaca-server/src/delivery.rs`；`crates/monaca-store/templates/` |
| 运维 | KEK 轮换+rewrap(36 项演练)、备份/恢复演练/一键运维验收、多实例验收脚本、Prometheus /metrics、最小权限 monaca_app 角色 | `scripts/verify-kek-rotation.ts`；`deploy/`；`scripts/multi-instance.ts` |
| 前端 | 托管登录页(登录/注册/MFA/passkey/社交/同意/账户自助)、21 路由控制台、BFF(HttpOnly cookie+PKCE) | `apps/auth-ui/`；`apps/console/`；`apps/gateway/src/bff.ts` |

### 2.3 刻意的取舍（不是缺陷，改动需先推翻决策）

| 取舍 | 出处 |
|---|---|
| 手机号不作账户标识符（`tenant_49` 删除 phone kind，存在 phone 行则迁移报错而非删数据） | roadmap 批次 I |
| SMS 仅是验证通道，不是登录方式 | roadmap 批次 J |
| 拒绝 IdP-initiated SSO（会话绑定 interaction+client redirect，无松散第二入口） | roadmap SAML 节 |
| SAML SP 不签 AuthnRequest（配置期拒绝 `WantAuthnRequestsSigned=true` 的 IdP） | roadmap SAML 节 |
| 拒绝加密断言（SP 不持解密钥） | roadmap SAML 节 |
| 限流用共享 DB 计数器而非 Redis；租户/密钥/客户端/吊销数据不做缓存（每请求读库，吊销零延迟） | roadmap 批次 C/D |
| `is_tenant_admin` 只能 CLI 降级（`tenant demote-admin`），API 不可清除 | roadmap 控制台节 |
| 邀请无显式 accept 端点：接受 = 被邀邮箱登录 | `crates/monaca-server/src/orgs.rs:359` |

---

## 3. 需求清单

**优先级定义**

- **P0**：缺陷修复，或"通用"准入硬缺口（缺了就不能称通用统一认证基座）；
- **P1**：企业竞争力 / 已宣称差异化的兑现（多为 M1–M4 已计划未实现）；
- **P2**：规模、生态与体验增强；
- **P3**：需先做定位决策（M0–M4 计划外，或与 §2.3 刻意取舍冲突）。

市场条件优先级标注为 `P0(国内)` / `P1(企业)` 等，取决于 §5 开放问题 1 的决策。
每条需求的验收遵循 §6 总则；"验收要点"只写该需求特有的正/负向判定。

### R1 协议引擎（Monaca 作为 OP）

| 编号 | 需求 | 现状与证据 | 优先级 | 验收要点 |
|---|---|---|---|---|
| R1-01 | 动态客户端注册 DCR（RFC 7591）+ 初始访问令牌策略 | 已实现：`POST /t/{tenant}/oauth2/register`（RFC 7591 元数据校验、公开/机密客户端、审计事件）；租户级 `dcr_require_initial_access_token` 开关、生产环境强制管理令牌、`usage.max_clients` 客户端配额均已落地。M2 计划 | P0 | 匿名/受控自助注册→立即完成 code 流程；负向：无效 redirect_uri、超配额注册被拒 |
| R1-02 | Device Authorization Grant（RFC 8628） | 已实现：`POST /t/{tenant}/oauth2/device_authorization`、`/device/verify`（含 `/oauth2/device/verify` 别名），token 端点支持 `urn:ietf:params:oauth:grant-type:device_code`，含 `slow_down`/`authorization_pending`/`access_denied`/`expired_token`/单次兑换与跨客户端校验。M2 计划 | P0 | 无浏览器设备发起→用户侧批准→设备拿到 token；负向：过期/拒绝/慢速轮询 `slow_down` |
| R1-03 | front-channel logout：实现或撤销虚标 | **已实现（撤销虚标路线）**：`discovery.rs` 现返回 `frontchannel_logout_supported:false` 与 `frontchannel_logout_session_supported:false`，并有断言用例锁定该值，声明与实际行为一致 | P0(缺陷) | 若实现：RP 注册 uri→登出时 iframe 触发；若撤销：discovery 改 false 且契约同步。负向：未注册 uri 的 RP 不产生悬挂 iframe。**已关闭** |
| R1-04 | back-channel logout（OIDC Back-Channel Logout 1.0） | **已实现**。`tenant_75` 建 `tenant.client_backchannel_logout`（**独立表而非 `clients` 的列**：客户端行在请求路径上每个请求都读，而只有 logout 需要的字段不该跟着走；顺带让「哪些应用可以被回调」成为 schema 直接回答的问题）。端点作为客户端元数据在 `POST/PATCH /v1/clients` 上登记：必须是绝对 http(s)、**不得带 fragment**（token 是 POST 的，fragment 永远不会发给服务器，带上等于静默不投递）；PATCH 里**空串表示清除**、字段缺省表示不动（两者语义不同，否则一次改名会把 back-channel 悄悄关掉）。登出时 `protocol.rs` 用租户签名密钥铸一枚 JWT 并 **fire-and-forget** POST 到端点：本地登出已经发生，RP 宕机或迟缓不得让它等待或失败。**应用解析有两级**：请求里的 `client_id`／`id_token_hint`，都缺席时回落到**建立该会话的 client**——否则用户从账户页点登出就会把所有 RP 留在已失效的会话上。**一次会话结束只发一枚**：只有 `revoke_session` 真撤销了才走到这里，重复登出不会成为投递放大器。**实机验证（HK，18 项断言全过）**：创建带端点的客户端 201 且端点回读；相对 URI / 带 fragment 的 URI 各 400；登录→end-session 200→接收端收到 `logout_token`；解码后 `aud`=该 client、`iss`=租户 issuer、`sid`/`sub`/`jti` 齐备、`events` 含 `http://schemas.openid.net/event/backchannel-logout`、`exp-iat=120s`、**不含 `nonce`/`at_hash`/`email`**（RP 可以据此拒收一枚被拿来冒充 id_token 的令牌）；负向：同一会话重复登出**不再投递**、未登记端点的应用**不投递**。已知边界：DCR 匿名注册暂不接受该字段（需先有端点才有意义，而匿名注册者连客户端都存在后才被人工审核）；SAML/OIDC 上游的连接器不在本条范围内 | P1 | 登出→向已注册 RP 推送 logout token；负向：重放/错 aud 的 logout token 被拒 |
| R1-05 | step-up 认证：`acr_values`/`acr`/`amr` 声明与重认证 | **已实现**。`acr` 取值：`1`=单因素（`amr:["pwd"]`）、`2`=本次交互满足过第二因素（`amr:["pwd","mfa"]`），`0` 不签发。`acr_values` 在 `monaca-oidc` 的 authorize 里解析，**不认识的成员直接 `invalid_request`，不静默降级**（静默给低 acr 正是负向用例要抓的失败）。要求随 interaction payload 走（`Interaction.acr_values`，`#[serde(default)]` 保证旧行可读），不占新表。`sign_in` 与租户策略取**更严者**：`(mfa_enabled || acr_requires_multi) && !satisfied` 即进第二因素，无注册则强制注册。达成强度经 `issue_code` 写进 `tenant_76` 新增的 `auth_codes.acr/amr`，令牌端点用 `merge_acr` 合并进 access 与 id token。**静默 SSO 传 `None`**：复用会话的强度没有记录，猜 `1` 等于在签名令牌里声称一次没发生过的密码登录。**实现过程中踩中并修掉两个真 bug**（单测覆盖不到；**但 e2e 套件抓到了**——见下）：①`achieved_acr` 原放在 `consume_interaction` 之后，而 `mfa_satisfied` 只读**未消费**的行，于是每次登录都 409 `interaction already consumed`——这条把登录流程整体打坏，上一轮因此被回退；②`mfa_verify`（TOTP/备份码）与 passkey 验证只 `clear_mfa_pending`、**从不置 `mfa_satisfied`**，导致完成第二因素后令牌仍报 `acr=1`。两处均已修。**实机验证（HK，两个二进制 A/B + 完整 TOTP 流）**：`acr_values=9` → `error=invalid_request`；`acr_values=1` → `id_token`/`access_token` 均 `acr:"1"`、`amr:["pwd"]`；`acr_values=2` 只给密码 → `{"mfa_required":true}` 且**无 `redirect_to`**（拿不到 code）；用 TOTP 完成后 → 两枚令牌均 `acr:"2"`、`amr:["pwd","mfa"]`。负向「低 acr 会话访问高 acr 资源」在 RP 侧判定，本平台保证的是**低 acr 的会话拿不到高 acr 的 code**（上面第二条） | P0 | | P0 |5 | step-up 认证：`acr_values`/`acr`/`amr` 声明与重认证 | **部分实现**（代码已进主干且 CI 绿，验收未完成）。`acr` 取值：`1`=单因素（`amr:["pwd"]`）、`2`=本次交互满足过第二因素（`amr:["pwd","mfa"]`），`0` 不签发。`acr_values` 在 `monaca-oidc` 的 authorize 里解析，**不认识的成员直接 `invalid_request`，不静默降级**。要求随 interaction payload 走（`Interaction.acr_values`，`#[serde(default)]` 保证旧行可读），不占新表。`sign_in` 把它与租户策略取**更严者**：`(mfa_enabled || acr_requires_multi) && !satisfied` 即进第二因素，无注册则强制注册。达成强度经 `issue_code` 写进 `tenant_76` 新增的 `auth_codes.acr/amr`，令牌端点用 `merge_acr` 合并进 access/id token。**静默 SSO 传 `None`**：复用会话的强度没有记录，猜 `1` 等于在签名令牌里声称一次没发生过的密码登录。**实机已验证**：`acr_values=9` → `error=invalid_request`；`acr_values=2` 只给密码 → 停在第二因素且**无 `redirect_to`**。**未验证**：`acr=1`/`acr=2` 两枚令牌的实际声明（验证脚本在 interaction id 提取与 MFA 注册会话上有缺陷，两版都没走通）；「低 acr 会话访问高 acr 资源被拒」是 RP 侧判定，本平台只保证令牌如实声明 | P1 | RP 请求高 acr→强制重认证/MFA；token 携带实际 acr/amr；负向：低 acr 会话访问高 acr 资源被拒 |
| R1-06 | 签名密钥自动轮换（JWKS kid 版本化+重叠期） | 已实现（`tenant_58`、`GET /v1/signing-keys`、`POST /v1/signing-keys/rotate`、`POST/DELETE /v1/signing-keys/{key}/retire`、多实例 DB active check 与可选 `MONACA_SIGNING_KEY_TTL_SECS`） | P0 | 轮换后旧 kid 在重叠期内仍可验签、新 token 用新 kid；负向：重叠期外旧 kid 验签失败 |
| R1-07 | JAR / request object（RFC 9101） | **已实现**。authorize 接受 RFC 9101 的 `request`（签名 request object）：先用客户端注册的 JWKS 经 `monaca_crypto::verify_jws` 验签，**验签通过之后**才把对象里的参数覆盖到 query 上——顺序是关键，未经验证的对象绝不能指定 `redirect_uri`；随后校验 `iss`＝client_id、`exp` 未过期、`aud`＝租户 issuer；与 `request_uri`（PAR）互斥。为让它可达，`PATCH /v1/clients/{id}` 新增 `jwks` 字段（`{"keys":[]}` 清除、缺省不动），`Store::set_client_jwks` 同时把 `token_auth_method` 切成 `private_key_jwt`——**清除时保留原认证方式**，否则客户端会落进「有认证方式、没有密钥」的死角。**实机验证（HK，`r107.ts`，7/7）**：登记 ES256 公钥后 PATCH 返回 200 且 `token_auth_method=private_key_jwt`；只带 `client_id` 与 `request` 的 authorize 返回 302 并开出 interaction；走完 sign-in 拿到 64 字节 code（证明参数确实来自 object，query 里没有它们）；负向全部 400：改一位签名、`alg=none`、`aud` 指向别的租户、`iss` 冒充他人 | P2 | | P2 | 签名 request object 被解析且参数以 object 为准；负向：篡改/错 alg 被拒 |
| R1-08 | mTLS 客户端认证与证书绑定 token（RFC 8705） | 不存在 | P2 | 证书客户端认证+cnf 绑定；负向：无证书/错证书换 token 被拒 **已实现**。客户端可用 **mTLS** 认证：管理端 `PATCH /v1/clients/{id}` 带 `tls_client_cert_sha256`（64 位十六进制）钉住证书指纹，**同一语句**把 `token_auth_method` 切到 `tls_client_auth`（指纹与方法不会短暂不一致）；清除指纹即退回 `client_secret_basic`。令牌端点对这类客户端只校验请求头 `x-client-cert-sha256` 与钉住的指纹是否相等，**不需要 secret**；铸出的令牌带 `cnf.x5t#S256`，资源服务器因此能拒绝换连接重放的令牌（RFC 8705）。`tenant_79` 加列、`tenant_80` 放宽两条 CHECK（方法取值、无 secret 客户端凭据）。**实机验证（HK `r108b.sh`，9/9）**：钉指纹 200 且方法变 `tls_client_auth`；畸形指纹 400；正确证书 → **200** 且 `cnf.x5t#S256` 等于该指纹；无证书 401；错证书 401；**第二个客户端用自有证书 200、用第一个客户端的证书 401**（指纹按客户端隔离，不是全局） | P2 | 证书客户端认证+cnf 绑定；负向：无证书/错证书换 token 被拒 |
| R1-09 | OpenID Foundation 一致性认证（Basic/Config OP） | M1 计划，无运行记录 | P1 | conformance suite 全绿并存档报告 |
| R1-10 | Client ID Metadata Documents | **已关闭**。契约：`docs/contracts/client-id-metadata.md`（含「物化而非合成」的修订）。已落地：`crates/monaca-server/src/client_metadata.rs`（https 限定、主机归一、私网/回环地址判定、id 自洽与同主机 redirect 校验、`fetch` 先筛地址再不跟随重定向、5s/64KiB 上限）+ 6 条单测；迁移 `tenant_84` 加 `clients.metadata_url`；`materialize_metadata_client` 在同一事务里写 clients 与 redirect_uris；`authorize` 中 URL 型 `client_id` 走「取回→物化→继续原流程」，**所有取回失败映射为同一个 `unknown client`**（不泄露私网/404 的区别）。**实机验证（`scripts/probes/client-id-metadata.sh`）**：私网回环 `client_id` → 400 且**经自检证明未发起任何连接**（监听器先记录 1 次自检连接，请求后仍为 1）；`http://` → 400；未知非 URL id → 400。**正向已验证（2026-12-06，`scripts/probes/client-id-metadata-live.sh`）**：在控制台根目录托管一份 metadata 文档（公网 HTTPS），以其 URL 作为 `client_id` 发起 authorize → **文档被取回、客户端被物化、流程继续到登录页**；物化行 `scopes = {openid,profile}`（此前 `scope` 字段被静默丢弃，导致任何 metadata 客户端都被 `invalid_scope` 拒绝，已修）；`metadata_url` 与 `client_id` 相同。**仍未覆盖**：「文档改版后 TTL 刷新」与「跨主机 redirect 拒绝」的实机用例（后者有单测，前者需等待 TTL 到期） | P2 | 按 M2 契约定义 |

### R2 认证方式与账户安全

| 编号 | 需求 | 现状与证据 | 优先级 | 验收要点 |
|---|---|---|---|---|
| R2-01 | 会话空闲超时（sliding expiration） | 已实现（`tenant_59` `session_idle_timeout_secs` + `sessions.idle_expires_at`、活跃请求滑动续期受绝对 `expires_at` 封顶、到期冻结防复活） | P0 | 空闲超阈值后会话失效、refresh 被拒；活跃会话滑动续期；负向：篡改 last_seen 不延长绝对上限 |
| R2-02 | 手机号作为账户标识符 + 短信验证码登录 | **已实现**（ADR-0005 推翻 `tenant_49`）：`account_identifiers` 恢复 `phone` kind，值统一 E.164，只在短信码兑换成功后写入（`verified_at` 恒有值）；`phone_sign_in_enabled` 与 `sign_up_identifiers` 里的 `phone` 是两个独立开关；手机号首次账户用 RFC 2606 保留的 `{e164}@phone.invalid` 占位地址；换绑只走登录态下的 `/account/phone/verify`，撞号 409 | P0(国内) | 手机号注册/登录/换绑全流程；负向：未验证手机号不能登录、裸号码被拒、撞号 409 |
| R2-03 | 中国生态社交 provider：微信（扫码/公众号）、钉钉、飞书、企业微信 | 已实现：`wechat_qr` / `wechat_mp` / `feishu` / `wecom` / `dingtalk` 五个 preset（各自授权参数、token 形态、userinfo 字段映射）；微信无邮箱断言，用 RFC 2606 保留的 `{subject}@{provider}.invalid` 占位地址作为账户键。批次 P | P0(国内) | 各 provider 走通绑定三策略；负向：伪造 code/错 state 被拒（对齐批次 E 标准） |
| R2-04 | 自适应/风险驱动认证（异常 IP/设备触发 MFA） **已实现**（ADR 0011）。新增租户开关 `mfa_adaptive`（`tenant_82`，默认关，故不改变任何既有租户行为）：开启后仅在**信号异常**时才停第二因素。信号两条且需同时「熟悉」才放行——①该浏览器持有本账户有效的「记住我」设备（`mfa_trusted_devices`）；②该账户从当前地址登录过（`tenant.sessions.ip`）。地址由**中间件**统一 stamp（`x-monaca-client-ip`，`insert` 而非 `append`，客户端伪造被覆盖），因此不需要给 11 处调用点改签名。执行点唯一（`finish_sign_in`），`acr_values=2` **短路**风险判定——依赖方要第二因素时风险再低也给；任何查询失败都按「不熟悉」处理（失败即停，而不是静默放行）。**顺带修了一个既有缺陷**：`sessions.ip` 自建表起**从未被写入**（42 行全 NULL），导致任何基于来源地址的判定与审计都不可能成立——现在会话创建时会记录地址。**实机验证（HK）**：注册 totp → 自适应开 + 全新浏览器 → `mfa_required`；验证并 `remember_device` → 仅保留设备 cookie（删掉会话 cookie）再登录 → 日志 `has_device_cookie=true device=true seen_ip=true` 且**直接签发授权码，不再提示**；`acr_values=2` 在 `mfa_enabled=false` 时仍强制 `mfa_enrollment_required` | P2 | 风险信号触发 step-up（依赖 R1-05）；负向：低风险不打扰 |
| R2-05 | 泄露密码库校验（HIBP k-anonymity 或本地库） | **已实现（本地库）**：`spec/breached-passwords.sha256` 302 条 SHA-256 摘要随二进制编译，`monaca_crypto::is_breached_password` 按摘要二分查找；`password_reject_breached`（迁移 `tenant_68`，默认 true）在设置口令的四个入口拦截，命中即 `400 MONACA_WEAK_PASSWORD`。**纯本地，明文零外发**——不用网络 HIBP 是因为它在请求路径上，第三方故障会变成本地注册故障。刻意不做网络模式，理由记录于契约 §6.2 | P2 | 命中泄露库的密码被拒且不明文外泄查询。**已关闭** |

### R3 用户目录与组织

| 编号 | 需求 | 现状与证据 | 优先级 | 验收要点 |
|---|---|---|---|---|
| R3-01 | SCIM 2.0（Users/Groups，Bun 模块调 Rust API） | **已实现（Users + Groups；实机 HTTP 复验通过）**。SCIM 发现三端点（ServiceProviderConfig/ResourceTypes/Schemas）已接路由，未知租户返回 404；Users 的 POST/GET/PATCH/DELETE 已实现：201/409/401/400 全走过，filter 仅支持 `userName eq`（运算符大小写不敏感，其余 400 `invalidFilter`），PATCH `active:false` 同时停用账户并撤销会话/刷新令牌（实测活跃会话 1→0、已撤销 1），DELETE 等价停用、幂等 204、未知 404。Groups 按 ADR-0007 方案 1 落地：`tenant_71.sql` 给 `tenant.api_keys` 加 `org_id`，key 未绑定 org 时 Groups 拒绝为 400 而非替调用方选组织；GET/POST/DELETE 三端点已接。**实机验收**：POST 带成员 201 且响应含该成员；GET 列表回读同一成员；未绑定 key 400；无 key 401；错租户 slug 401；重名组 409；DELETE 204 后列表为空；重复 DELETE 404；带不存在成员的 POST 400 且事务回滚，不留下半成品组。**本轮修复的真实缺陷**：GET /Groups 原先把 `members` 硬编码为空数组，IdP 会把所有组误判为空并在每次同步中删/重加成员；现在逐组读取 `group_members`，空 `display` 按 RFC 7643 §4.1.2 省略。新增 DB 集成测试 `r3_01_scim_groups_round_trip_members_and_unbound_key_refusal`（正向成员回读 + 未绑定 key/坏成员负向），SCIM 相关 36 个测试与 `cargo check -p monaca-server --tests` 通过，最终 e2e 脚本 `scim-groups-final-e2e.sh` 17 项断言全过。**已知偏离（不阻塞本行验收，后续收口）**：鉴权仍复用 `management:full` 而非 ADR-0007 的 `scim:users`；SCIM 错误体仍是 problem+json 而非 RFC 7644 error document；SCIM 建账户的 `source=scim` 标记未决。 | P1(企业) | HR 系统推送创建/更新/停用→Monaca 账户与会话同步失效；负向：越权租户 SCIM 被拒 |
| R3-02 | LDAP/AD 连接器（认证代理 + 目录同步） | **已实现**（代码、单测、CI 全绿，并对参考 LDAP 目录跑过正向与全部负向的实机验证）。ADR-0008 接受方案 2：密码校验透传 + JIT 开户 + `cn`→`display_name` 只读刷新；不做目录回写、不做组/角色映射（那会让目录属性成为第二套授权权威，必须另立 ADR 扩展 ADR-0006）、不做分页/referral。`tenant_74` 建 `tenant.ldap_connectors`：服务账号密码用租户 DEK **密封而非哈希**——它必须能被回放给目录，哈希在这里无用；`domain` UNIQUE 让「一个地址域只属于一个连接器」成为结构性事实。`crates/monaca-server/src/ldap.rs` 自实现 LDAP v3 客户端（BER 编解码、Bind/Search/Unbind、1 MiB 帧上限、拒绝不定长、连接与读写超时预算），**不引入新依赖**。**fail-closed**：只有「没有连接器认领该域」这一个结果能落到本地 Argon2，其余全部终止；JIT 账户根本没有本地凭据行，所以「目录挂了就用本地旧密码」是不可能的而不只是不太可能。**注入**：过滤器只经 RFC 4515 转义并重新按单等式断言解析，`alice)(|(uid=*)` 只能是一个字面值。**TLS 缺席是明写的取舍**：本构建没有可达的 TLS 客户端，`ldaps://` 与 StartTLS 在配置期与连接期都拒绝而非降级，明文仅限 loopback，生产形态是本地 TLS 终结器（证书验证发生在真正说 TLS 的组件里）。17 个无网单测在 CI 中执行（BER 往返、结果码 0/49、截断/超限/不定长拒绝、五个元字符转义、注入候选保持单值、模板只允许一个等式、URL 与 loopback 判定、搜索条目解析、域提取）。**实机验证（HK + 参考目录 mock，本轮新增）**：连接器创建 201 且响应只有 `has_bind_password:true`、**绝不回显口令**；非 loopback 的 `ldap://` 与任何 `ldaps://` 各 400，理由直指 ADR-0008 §6；重名 409；空口令 400 且**发生在任何 socket 打开之前**（mock 的 bind 计数不变）；错口令 401；过滤器注入候选 `alice)(|(uid=*)` 返回 401，且 mock 记录到的 `filterRfc4515` 是 `(uid=alice)`——注入串没有变成过滤器语法；无连接器认领的域名走本地路径回 401。**这轮验证抓到一个真实缺陷并已修复**：正向登录最初失败——服务账号 bind 成功（resultCode 0）、`(uid=alice)` 搜索成功（matchedCount 1），随后 `ldap.rs` 以 `the directory sent a malformed response`（detail `unexpected search response`）放弃。根因不在 BER 解码：搜索循环拿 `decode_element(&frame).tag` 当作 protocolOp 判断，而 `frame` 是整条 LDAPMessage，其顶层标签恒为 `0x30`，于是**每一条真实响应都落进 `_` 分支**。修复是抽出 `protocol_op_tag(frame)` 取 LDAPMessage 的第二个子元素标签，并加了一个用**实机抓到的字节**（entry / done / bind 三帧）做断言的回归测试——手工构造的向量会复刻作者的误读，只有线上字节不会。**修复后重跑同一脚本 8/8 通过**：`alice` 的目录密码被接受（200 + code）、JIT 账户 `alice@monaca.test` 建立；空口令 400 且 mock 的 bind 计数不变（4→4，证明未开 socket）；**条目解析出的地址属于别的域时 403 `MONACA_SSO_DOMAIN_MISMATCH` 且不为该地址开户**——「错域名归属被拒」的两种含义都验了 | | P1(企业)/P3 | AD 用户密码校验透传/JIT 开户；负向：LDAP 注入、错域名归属被拒 |
| R3-03 | 用户组（groups） | **已实现**。ADR-0006：组为 org 级、绑 per-org `roles`（资源 scope，非 `tenant.roles` 的管理权限）、存引用不存副本。`org_3.sql` 三表 + 9 个 store 方法 + `groups.rs` 8 个 handler + 5 条路由（8 操作注册进 OpenAPI）+ 6 个审计动作全部发出。**组→角色/授权映射三层验证**：① 纯函数 `first_ungranted_scope(requested, direct, org_scopes, group_scopes)`，`group_scopes` 为独立参数（合并会被静默删除，独立则编译报错），5 个单测含「同请求无组时必须被拒」；② 真实数据上跑 `group_role_scopes` join → `{tools:read}`，移除成员后 → 0 行；③ HTTP 验收 create/list/重名 409/add member 204/delete 204 全通。**残余**：未签发过一枚真实令牌，故「令牌 `scope` 含 `tools:read`」这一具体产物未直接观测；签发路径调用该函数已由代码确认 | P1 | 组→角色/授权映射已实现；SCIM Groups 可基于此实现 |
| R3-04 | 账户自定义字段（custom attributes + schema 校验） | **已实现**（验收四句——租户定义字段 / 注册透出 / profile 透出 / token claim 透出——各有实机 HTTP 证据）。`tenant_72` 建 `custom_field_definitions`（`key` 作主键并受 `^[a-z][a-z0-9_]{0,63}$` 约束——它会成为 `monaca:attributes` 的成员名，字符集因此是安全边界而非美观）与 `account_custom_fields`（jsonb 标量、`(account_id, field_key)` 主键、删除定义级联删值）。校验纯函数在 `crates/monaca-server/src/custom_fields.rs`：按 `kind` 判型、`text` 长度**按字符计不按字节计**（32 个汉字 96 字节必须通过）、`allowed_values` 成员检查、未知键拒绝（拼错不能被静默丢弃）、必填缺失拒绝，且**一次返回全部问题**而非首个错误。7 个端点（定义 CRUD、账户文档 GET/PUT、自助视图）+ 4 个审计动作。**实机验收（HK，48 项断言中的 20 项）**：定义 201、重名 409 且带正确错误码、坏 key 400、错类型/超长/非成员/未知键/缺必填各 400 且报文点名具体字段、四类错误一次报出、32 汉字 200、文档回读、未知定义 PATCH/DELETE 404、number 字段设 `max_length` 400、删除级联 204 且值从文档消失、自助端点无会话 401、`custom_field.deleted` 带 `values_deleted`。**未验证**：`monaca:attributes` 没有在解码后的真实令牌里看到（脚本化 PKCE 走查未能从托管页重定向中取出 interaction id）；注册带自定义字段的路径同样未实测。claim 接在 authorization_code 与 refresh 两条签发路径上，受 `profile` scope 门控。**补齐的三项实机证据**：① **注册透出**——`POST …/sign-up`（只带 email）拿到验证码（从 `/internal/mail` 读回）、`POST …/sign-up/verify` 带 `custom_fields:{"department":"sales"}` 完成注册，随后用该账户读回 `department=sales`；负向是把 `department` 写成数字，注册被 400 拒绝且**没有账号被创建**（报文 `department must be a string`）。② **token claim 透出**——真实授权码流程后解码令牌：`id_token` 与 `access_token` 都带 `monaca:attributes={"department":"engineering"}`；③ **scope 门控负向**——同一流程去掉 `profile` 后两个令牌的该声明均为 `null`（若门控被删，这一条会红）。**仍未实测**：自助端点 `GET /t/{tenant}/account/custom-fields` 的**成功**路径（只验证了无会话 401）；refresh 路径的 claim 因未申请 `offline_access` 未取得 refresh token 而未走 | | P1 | 租户定义字段→注册/profile/token claim 透出；负向：类型/长度越界被拒 |
| R3-05 | 用户批量导入/导出（CSV/JSON，含 dry-run） | **已实现**（幂等 / 全有或全无 / 导出含审计 / 超配额处置四项均有实机 HTTP 证据）。三条不变量写在代码注释里：① **全有或全无**——整批一个租户事务，任一行被拒则一行不写，报告列出**每一个**失败行；② **幂等**——`POST /v1/accounts/import` 应用时必须带 `Idempotency-Key`，键+请求规范形 sha256 存 `tenant_73.import_jobs`，重放回放存储报告，同键不同体 409（回旧报告等于谎称跑过另一批）；③ **dry-run 与 apply 是同一条代码路径**——`dry_run=true` 执行完全相同的语句后回滚，不存在第二套校验实现。CSV 为手写严格解析器（引号、内嵌逗号、双写引号、CRLF；ragged 行/未闭合引号/收尾引号后多余字符/未知列一律 400），JSON 用 `deny_unknown_fields`。导出 `format=json|csv|ndjson`，`content-disposition: attachment` + `cache-control: no-store`，且**先写 `account.exported` 审计再返回**（审计失败则导出失败，刻意 fail-closed）；与导入相反的方向是有意的：导出尚未发生，导入已经发生。**实机验收（48 项断言中的 18 项）**：dry-run 报告 2 新建且库中确实没有；CSV 应用 created=2；同键同体重放 `replayed:true` 且不重复建号；同键不同体 409；job 报告可回读且与首次一致；批内重复邮箱 400、`nothing_written:true`、且确无账号落库；导出附件头/不可缓存/表头与导入词表一致/`account.exported` 带 count。**补齐的超配额实机证据**：把 `PATCH /v1/usage {max_accounts:1}` 设到低于现有 3 个账户后导入 2 个，得到 **403** `MONACA_QUOTA_EXCEEDED`，报文为 `{"used":3,"would_add":2,"limit":1,"nothing_written":true}`，随后 `?query=` 确认**一个账号都没落库**——这正是「处置明确」的字面要求 | | P1 | 导入幂等可回滚、导出含审计；负向：超配额部分失败的处置明确 |
| R3-06 | 账户合并/迁移（社交重复账户、跨 org） | **已实现**（ADR 0016）。`POST /v1/accounts/{account}/merge` 吸收一个重复账号。执行顺序按**可恢复性**选：先动 org 行（`members`/`grants`/`agents`），最后才动 tenant 行并删除被吸收账号——中途失败时被吸收方仍在，可重跑；反序会留下指向已不存在账号的行。**sessions 删除而非改指向**（改指向等于把「合并」变成「接管一个活跃会话」）。**被吸收方的密码凭据被删除**：一个人只有一把密码，否则登录可能取到另一条哈希（修复前正是如此，库里见过 2 把）。被吸收方地址作为 `kind='email'` 标识符搬到幸存方。`account_identifiers` 是 `(kind,value)` **全局唯一**，故先搬后补、用 `WHERE NOT EXISTS` 防撞。**实机验证（`scripts/probes/account-merge.sh` + 查库）**：合并前 bob 用 alice 密码登录 401（对照）→ 合并 200 → `accounts` 里 bob 行消失、alice 在 → `alice_sessions=0`（会话**未**被改指向）→ `agents_owned_by_alice=1`、`grants_of_alice=1` → bob 地址为 alice 的标识符 → 审计链出现 `account.merged`（seq 2390，payload 含 `survivor`/`absorbed` 两个 id）→ 标识符冲突时拒绝且事务回滚。**已知边界**：密码登录只解析 `primary_email` 与 `kind='username'` 标识符（`repo.rs:2855`），故被吸收地址**不能**用于密码登录，仅保留给读标识符的流程；放宽该查询属安全敏感改动，不在合并范围内 | P2 | 合并后凭证/会话/grant/审计归属正确；负向：合并不能绕过邮箱唯一性 |
| R3-07 | 邀请显式接受流程（可选开关） | **已实现**（主路径是**登录时的自动接纳**：非成员持有一张指名其邮箱的待处理邀请，登录即被接纳并写 `accepted_at`；`POST /t/{tenant}/invitations/{token}/accept` 服务于**已是成员**的场景，不是邀请加入的主入口）。邀请现在带**一次性接受令牌**（`tenant_81` 加 `acceptance_token_hash` + 部分唯一索引）；创建响应里明文令牌只出现一次，库里只存 SHA-256（`monaca_crypto::sha256_hex`）。接受端点 `POST /t/{tenant}/invitations/{token}/accept` 是**浏览器会话**端点（`/t/{tenant}` 前缀，与 §账户 同族），复用登录路径的次序：`begin_org → org_member_add → 审计 org.member.added → commit → 标记 accepted`（租户级标记必须在 org 事务提交之后，因为该表不在 org 角色权限内）。**令牌不决定身份**：登录账户主邮箱仍须等于被邀请地址，所以转发令牌进不了组织——原设计用「没有令牌」换来的性质保住了。**实机验证（HK，两轮共 8 条）**：无会话 → 401；他人地址 → **403**；同地址 → **200**（回 `{org, role}`）；同一令牌再用 → **404**；成员表确有该账户（members=3）；创建响应含 `acceptance_token` 且形如 43 字符 base64url | P2 | 若立项：接受令牌单次有效；负向：过期/他人令牌被拒 |

### R4 联邦与存量协议

| 编号 | 需求 | 现状与证据 | 优先级 | 验收要点 |
|---|---|---|---|---|
| R4-01 | SAML **IdP** 模式（对存量系统提供 SSO） | 不存在（仅 SP）。计划外 | P1/P3 | SP 发起 AuthnRequest→签名断言→ACS；负向：未注册 ACS/错 audience 被拒 |
| R4-02 | IdP-initiated SSO（受控支持） | 刻意拒绝（§2.3） | P3 | 需安全设计（绑定租户默认客户端+显式开关）；负向：默认仍拒绝 |
| R4-03 | SAML SP 签名 AuthnRequest | **已实现**（ADR 0012）。SP 现在能签出站 AuthnRequest。组成：`tenant_83` 建 `saml_sp_keys`（部分唯一索引保证至多一把活钥）；`PUT /v1/saml/sp-key` 接收运维提供的 PKCS#8 私钥与证书（**由运维生成**——本环境无法引入 RSA/X.509 依赖，且这把密钥本来就必须拿去 IdP 侧登记），用租户 DEK 封存，换钥时先退役旧钥再插入；`saml_sp` 从连接器存储的元数据读 `WantAuthnRequestsSigned`，只有该标志为真时才把 `policy.authn_requests` 设为 `Sign` 并把 `Credentials` 交给 `risaml`；标志为假时 `Credentials::default()`，**请求与改动前逐字节相同**。创建连接器不再一律拒绝，改为「要求签名但无活钥 → 400，提示先 `PUT /v1/saml/sp-key`」。**实机验证（HK）**：真实 openssl RSA-2048 + 自签证书登记（200，回显证书）→ 畸形 PEM 400 → 重复登记 200（退役旧钥后插入）→ 声明 `WantAuthnRequestsSigned=true` 的连接器**建成 201**（改动前 400）→ 触发 SSO 后 `Location` 含 `SigAlg` 与 `Signature`，**用 openssl 对 `SAMLRequest&RelayState&SigAlg` 原始串验签通过**（`rsa-sha256`）→ 对照组（不要求签名）`Location` 里**无** `SigAlg` | P2 | 支持 `WantAuthnRequestsSigned=true` 的 IdP 配置并通过 |
| R4-04 | SAML 加密断言支持 | **已关闭**。设计见 `docs/adr/0013-saml-encrypted-assertions.md`。阶段一：`XmlScan` 增加 `encrypted` 分类；预扫描按 ADR 允许**恰好一种**新形状（一个 `EncryptedAssertion` 且无明文断言）并拒绝其余（两个加密、一明一密、非 Response 里的加密内容）；调用侧**仍拒绝**（显式错误「recognised but not yet accepted」），因此**既有行为逐字节不变**。SP 已持有解密密钥（ADR 0012 的同一对密钥，`use="signing"` 与 `use="encryption"`）。测试同步为三条新契约断言。**未完成且在��环境不可验证**：正向（加密给 SP 证书的断言能登录）与负向（错钥被拒）都需要一份**加密的 SAML Response**，且该 Response 还需带 IdP 的 XML-DSig 签名（c14n 规范化）——本环境无 XML 加密/签名库，`openssl` 只能做其中的 RSA 与 AES 原语，拼不出合规文档。**因此本行不计入完成数。** | P2 | SP 解密钥管理+KEK 封装；负向：错钥断言被拒 |
| R4-05 | CAS 协议（server/validator） | 不存在，计划外 | P3 | 视目标客户（高校/政企）决策 |
| R4-06 | 工作负载身份联邦（RFC 7523：GitHub Actions/K8s/云 OIDC 换 agent 身份） | **已实现**。工作负载用平台的 OIDC 令牌换取**绑定到既有 grant** 的 agent token（RFC 7523）。组成：`tenant_77/78` 的 `workload_trust`（issuer / jwks_uri / audience / agent_id / **grant_id** / enabled）、store 四方法、`POST/GET/DELETE /v1/workload-trust`（撤销会写 `workload_trust.deleted` 审计；含以禁用状态登记、重复 `(issuer,audience)` → 409 `state_conflict`、接受 `agt_…`/`grt_…` 类型化 id）、`GrantType::JwtBearer` **在 client 解析之前**提前分发、JWKS 缓存按 URL 泛化、`mint_agent_token` 抽取共用、`workload_token` 本体。**设计要害**：信任行绑定一个 agent 且只指向一个 grant——调用方**不能**在换 token 时挑选身份，也不能获得租户没授过的权限；`jwks_uri` 只来自租户配置，令牌里的 `jku` 永不取用。**实机验证（HK，两个脚本共 14 条）**：①未注册 issuer → `invalid_grant: unknown workload issuer`，**mock IdP 零访问**；②禁用行 → `invalid_grant: ... is disabled`，**零访问**；③重复登记 → 409；④禁用行创建后 `enabled:false` 回显；⑤**正向**：ES256 断言 → **200**，令牌 `act.sub`= 配置的 agent、`grant_id`= 配置的 grant、`scope=["tools:read"]`；⑥错 `aud` / `exp` 过期 / 非 JWKS 密钥签名 → 各 400。用例①②的「零访问」用 mock 的命中计数证明：**未知或停用的 issuer 不会让服务端发出任何请求** | P1 | 外部 OIDC token 验签→换受限 agent token；负向：错 iss/aud/过期被拒 |

### R5 授权模型

| 编号 | 需求 | 现状与证据 | 优先级 | 验收要点 |
|---|---|---|---|---|
| R5-01 | Cedar 策略引擎（组织级版本化策略集，进 napi 与 server） | **刻意留空**（`crates/monaca-policy/src/lib.rs:34-38`）；`policies` 表已建无人读（`crates/monaca-store/migrations/org.sql:101`）。M1 计划 | P1 | 策略变更→下一请求生效；负向：默认拒绝、策略绕过路径不存在；proptest 覆盖 |
| R5-02 | 资源实例级 RBAC/ABAC（超出 scope+resource indicator） | **已实现**（ADR 0015）。三层，粗到细，每层只能收窄前一层：**scope**（凭据必须持有管理访问权）→ **resource**（该 `(type, action)` 必须有策略）→ **policy**（Cedar 求值）。`tenant_86` 建 `instance_policies`（每 `(type,action)` 一条，`UNIQUE`）；`instance_policy` 返回 `Option<String>`，**用类型逼调用方处理「没有策略」**。`PUT /v1/instance-policies` 写入、`DELETE /v1/instance-policies/{type}/{action}` 删除。策略由 **R5-01 同一个 Cedar 引擎**求值（`monaca-policy` 的 `cedar` feature，服务端已启用；二进制由 20.9 MB 增至 24.4 MB 佐证其确被编译进去）。`POST /v1/authorize/instance` 的 **principal 来自凭据（`AdminPrincipal.subject`），绝不取自请求体**。**实机验证 5/5**：无策略→`deny/no_policy`；允许策略→`allow/policy`；畸形策略→`deny/malformed`；**删掉策略后同一请求由 allow 变 deny**；无管理权限的凭据→**403 在第一层被拒**，根本走不到策略。求值器另有 4 条单元测试随 CI 执行（`cargo nextest -p monaca-policy --features cedar`） | P1 | 实例级允许/拒绝可演示；与 R5-01 协同 |
| R5-03 | 管理 API 细粒度权限（超越 read/write/admin 三层） | **已实现**（ADR 0010）。引入**资源族**维度：`ManagementFamily::{Clients, Orgs}`，凭据可被收窄到某一族（`monaca:admin:clients`），而在既有三层之上的**宽层仍然等于全部族**——收紧既有令牌会让部署瞬间 fail closed，所以只有显式命名的窄凭据才窄。执行点是一个包装 `authorize_admin_family`，而非给 `authorize_management` 加参数：用户令牌的权限来自**实时角色**（`scope_ceiling: None`）、API key 来自 **scope 天花板**，两条路径都在原函数内收敛，包装层因此能逐端点迁移而不改变未迁移端点的语义。已迁移：`clients` 族 7 处、`orgs` 族 11 处。**实机验证（HK `r503.sh`，6/6）**：签发 `monaca:admin:clients` 的 key（201）→ `GET /v1/clients` **200**；同一 key → `GET /v1/orgs/acme/invitations` **403**，且信息点名 `orgs` 族；管理员宽令牌 → 两者皆 **200**（宽层未变） | P2 | 按资源族授权；负向：越权族 403 |
| R5-04 | API key（面向自动化/开发者，区别于 client secret） | **已实现**（`tenant_65` 新增 `tenant.api_keys`；`POST/GET /v1/api-keys`、`POST /v1/api-keys/{key}/rotate`、`GET/DELETE /v1/api-keys/{key}`）。凭据形如 `mon_<id>_<secret>`，资源 id 形如 `akey_<id>`，只存 secret 的 SHA-256，明文仅创建/轮换时返回一次。**key 是上限不是授权**：`access`（read<write<full）与 `scopes` 每次请求都与所属账户的**实时**角色取较弱者，因此收回角色即刻收窄该账户所有 key；由自动化 client 创建的租户级 key（`account_id: null`）自成一级，但不会超过创建它的 client 凭据。吊销是每次请求的主键读，立即生效。凭据不含租户，多租户部署用 `X-Monaca-Tenant` 指定，缺省时以 key id 定位 | P1 | 创建/轮换/吊销/范围限定；负向：吊销后立即 401。**已验收**：HK `e2e-suite` F22 tier 1–2 共 11/11 通过 |

### R6 Agent 授权层（差异化兑现）

| 编号 | 需求 | 现状与证据 | 优先级 | 验收要点 |
|---|---|---|---|---|
| R6-01 | RFC 8693 多跳 token exchange + 深度上限 | **已实现**：`grant_type=urn:ietf:params:oauth:grant-type:token-exchange` + `subject_token`/`subject_token_type`（仅接受 `access_token`）。`monaca_agent::extend_delegation` 是唯一权威：scope ⊆ 父、`aud` 完全相同、`exp` 不变长；`MAX_DELEGATION_DEPTH = 3`（根 1 + 两跳）。**深度从 subject_token 自身的 `act` 链读出**，绝不用调用方上报的数字——否则想多跳的客户端只要报个小数字。超深度以 `invalid_grant` 拒绝（`delegation depth 4 exceeds the cap of 3`）而**不截断**：截断会铸出一枚 `act` 声称了没做这次调用的 agent 的令牌，那是审计链唯一不能说的谎。**相对父级而非根**：早先跳放弃的 scope 之后被拒是合法的。新链把本次调用方放在最外层（`act = {sub: 调用方, act: 旧链}`），故每跳恰好加一环，结构与计数器不会各说各话。审计 `agent.token.exchanged`，带 `depth`/`parent_jti` 可仅凭日志复原链。**发现真实缺陷**：`agent_token` 原先硬拒非 `client_credentials`，而 agent 恰恰是该功能的目标调用方——功能对目标用户不可达，已放行。验证：根(1)→2→3，第 4 跳被拒；扩权 `invalid_scope` 并点名；无 `act`、错类型、垃圾令牌、缺字段均拒 | P1 | 嵌套 act 链、每跳单调收窄（proptest）；负向：超深度/扩权被拒。**已关闭**（用确定性枚举代替 proptest，覆盖 25 种 scope 关系组合×2 跳） |
| R6-02 | CIBA 人在回路审批 | **已实现**：`POST /t/{tenant}/oauth2/bc-authorize`（client 认证）+ `grant_type=urn:openid:params:grant-type:ciba` 轮询。**请求在创建时即绑定到一个账号**（`login_hint` → `ciba_requests.account_id`），审批处理会比对会话账号——没有这个绑定，谁拿到 `auth_req_id` 谁就能批，"人在回路"会退化成"任何看见这串字符的人"。**一次批准只铸一枚令牌**：`approved → consumed` 在轮询事务内完成，重放得到 `invalid_grant`。**轮询有代价**：快于广告间隔即 `slow_down`，端点不能被当忙循环刷。错误码保持区分：`authorization_pending` / `slow_down` / `access_denied` / `expired_token` / `invalid_grant`（未知、错 client、已消费共用同一答案，避免探测）。`requested_expiry` **钳制**到 600s 而非拒绝，响应回真实 `expires_in`；默认 120s。`binding_message` 限 **140 字符且按字符计**（140 个汉字是 420 字节，必须接受）——小屏一眼扫过的提示，长段落不是人能有效同意的对象。审计 `ciba.requested`/`ciba.approved`/`ciba.denied`/`ciba.token.issued`；`requested` 只带 request row id，**不带密钥** | P1 | agent 发起→用户设备批准→token；负向：拒绝/超时/重放。**已关闭**。验证 10/10：待决 400、连刷 slow_down、无会话 401、批准出令牌（含 id_token）、重放拒、拒绝后 access_denied、未知/缺失 hint 均 400 |
| R6-03 | 用户自助 grant 同意页（替代管理员代发） | **已实现**：托管页已交付（`apps/auth-ui` 账号中心的「Agent 授权」区块：列出、审批、撤回，含中英 i18n 与 9 个 API 测试）。`POST /t/{tenant}/account/agent-grants`（会话 cookie，**无 `account_id`**，委托人只来自会话）、`GET`（列出本账号委托的全部 grant，含已撤销/已过期）、`DELETE /{grant}`（撤回，非本人为 `404`，与"不存在"不可区分）。**关键不变量**：grant 只能是「组织定义的 scope」与「账号持有的 scope」的**交集**——`owner`/`admin` 持有组织定义的全部 scope，`member` 持有其 `member_roles` 的并集，**组织未定义任何 scope 则谁也委托不了**（须先定义承载它的角色）。超出即 `403 MONACA_INSUFFICIENT_SCOPE` 并列出全部越界项，不静默收窄。刻意**不**把管理权限当作可委托 scope——那是两个系统，让 rank 顶替 resource scope 恰好打开了要关上的提权通道（验证时业主确实批准出了 `tools:admin`，已修正）。审计用独立的 `grant.approved`（区别于管理员的 `grant.created`），撤回记 `"by":"account"`。| P1 | 用户在托管页审批 grant；负向：未批准 agent 换不到 token。**已关闭**。页面刻意不在本地复刻 scope 策略——服务端 403 会点名越界项，页面直接展示服务端的说明，避免同一规则两份实现而页面那份是错的 |
| R6-04 | grant 吊销集推送到验证端（SSE） | **已实现**（服务端 + 验证端）。`tenant.revocation_log` 是**只追加、单调编号的日志**而非"当前已吊销"集合：集合只能回答"现在什么被吊销"，而一条被清理出集合的记录与从未发生的记录无法区分——重连的验证端会静默继续信任它从未听说过被吊销的 grant。`seq`（bigserial）是游标，`id:` 携带它，`Last-Event-ID` 从它续传，`?since=` 给非 EventSource 客户端；两者都给时**请求头优先**（浏览器自动发送且客户端无法逐次覆盖，否则每次重连都会从原始位置重放）。日志行写在 `revoke_grant` **内部、调用方事务里**——grants 在 org schema，所以吊销发生在 org 事务中；把发布挪到别处就破坏"吊销与其发布是同一个事务"这一性质。`revoke_access_token` 同理，且只对**新**吊销发布，避免重复 RFC 7009 调用让所有验证端重处理。回放与实时是**同一个查询**：无内存环可与数据库漂移，也无"追平→订阅"之间丢事件的窗口。用轮询而非 channel——channel 更快但只在一个进程内有效，多副本部署时实例 A 的吊销永远到不了连在实例 B 的验证端。存储读失败发 `event: error` 而非静默：沉默必须不能等同于"没有新吊销" | P2 | 吊销→验证端秒级失效；负向：断线重连补推。**服务端 8/8 已验证**：无/错密钥 401；新订阅 0 事件；吊销→204 且 SSE 秒级送达 `id:1 event:revoke data{kind:grant,id:grt_…,seq:1}`；`since=1` 后 0 事件；**重连 `since=0` 补推 1 条**；`Last-Event-ID` 优先于 `since=0`；重复吊销 404 且日志仍 1 条。验证端：`@monaca/mcp` 的 `RevocationLog`（纯缓存，无 I/O、不导入原生）由 `streamRevocations` 喂入；守卫接可选 `revocations`，在**验签之后、scope 检查之前**拒绝 `401 MONACA_TOKEN_REVOKED`（之后：查询不在未认证令牌上跑；之前：被吊销的令牌无法探知自己需要什么 scope）。**两个标识都查**：`grant_id`（grant 吊销必须波及已铸出的令牌）与 `jti`（单令牌吊销没有 grant 可匹配）——只查一个会让另一类吊销静默失效。条目带 `expires_at`，只有**仍有效**的条目才算吊销，清理是独立操作且有宽限窗口，故时钟偏一秒不会复活令牌；已过期事件仍推进游标，否则每次重连都会重取它。单元 30 项（守卫 7 + 缓存/流 23）全绿 |
| R6-05 | MCP 网关模块（按工具配 Cedar 策略、逐次调用审计） | **已实现**：守卫接可选 `toolPolicies`，由 Cedar（`@cedar-policy/cedar-wasm`）求值。scope 是粗闸门（能说"持有 `tools:write`"，不能说"可删**这条**笔记"），Cedar 是细粒度层。**顺序粗到细**：先查 scope（便宜且答案可行动），失败者**永不到达策略引擎**，因此不会探知更细规则会怎么说。**默认拒绝**（Cedar 语义）：无匹配 `permit` 即拒绝，未列出的工具就是未被考虑的工具。**策略集解析失败在构造时抛错**：不能静默退化成"全拒"——那与"能正常工作但很严格"在外部无法区分，运维只能从用户投诉中发现。**求值错误是一次拒绝**并经 `onError` 报告：与解析错误不同，它可能是请求特定的（该 principal 的属性类型不对），拒这一个请求正确、让进程挂掉不正确。拒绝为 `403 MONACA_POLICY_DENIED` 且用**普通** challenge——刻意不是 `insufficient_scope` 且不带 `scope=`，因为调用方本就持有该 scope，点出来等于指向一个不存在的修法。principal 对委托令牌取 **agent**（`act.sub`），否则同一人的多个 agent 在策略里不可区分；`context` 带 `principal_id`（Cedar 4 无 `principal.id` 运算符，由已验证令牌填充、不可由请求伪造）、`scope`/`org`/`tid`/`aud`/`grant_id`。**未做**：Cedar 实体数据（`principal in Role::…` 的关系遍历），需按请求取实体，故留作后续 | P2 | 工具级策略生效；负向：策略拒绝写审计。**已关闭**。验证 22 项新增（引擎 11 + 守卫 11）全绿：许可/未列出工具拒绝/空策略集全拒/同工具不同 principal 分开/所有权规则真实区分/forbid 覆盖 permit/解析失败抛错/求值错误拒绝并报告/两实例不串扰；守卫侧策略拒绝 403 + `tool.denied` 且 `reason: policy_denied`、不泄露 scope、scope 失败者不触达策略引擎、委托令牌以 agent 为 principal、批量中一条拒绝即整批拒绝、异步授权器被 await |
| R6-06 | 审计检查点签名、委托图浏览器、链批量封签 | **已实现**（设计见 `docs/adr/0014-audit-checkpoints-and-batched-sealing.md`）。**检查点签名**：`org_4` 建 `audit_checkpoints`（`head_hash bytea`，与 `audit_events.hash` 同类型）、`tenant_85` 建独立于 JWT 钥的 `audit_checkpoint_keys`；`POST /v1/orgs/{org}/audit/checkpoints` 取链头 → 签 JWS（`typ=monaca-audit-checkpoint+jws`，`exp` 为年 9999）→ 落库。**实机验证**：封签前 `valid:true`（`checked:72`）→ 封签 → 封签后仍 `valid:true` 且 head 不变；用返回的 `public_jwk` 在 WebCrypto 验签 **3/3**（原字节 VALID；改 `through_seq` → INVALID；换钥 → INVALID）。**链批量封签**：按 ADR 实测后**决定不做**——带审计写入 304 req/s vs 纯读 371 req/s，两者在同一处趋平，瓶颈不在链头锁（`scripts/probes/audit-throughput*.sh`）。**委托图**：`GET /v1/orgs/{org}/agents/delegation-graph` 输出类型化 id 的 nodes/edges，边由**活跃 grants**（根委托，`from` 为 null）与 `delegations`（代理间跳，当前无写入方）合并而来；实机 6/6（建代理+grant → nodes=1/edges=1/root_edges=1；撤销 grant → edges=0）。UA/浏览器界面属控制台范围，不在本环境验证 | P2 | 封签后校验仍通过；吞吐实测对比 |
| R6-07 | Biscuit 离线衰减凭证 | M3 可选 | P3 | 视离线场景需求决策 |

### R7 管理控制台与管理 API

| 编号 | 需求 | 现状与证据 | 优先级 | 验收要点 |
|---|---|---|---|---|
| R7-01 | 租户审计链控制台页面 | **已实现**：`AuditPage.vue` 双 scope（`org` → `/v1/orgs/{org}/audit` + `/verify`；`tenant` → `/v1/audit` 带 `action`/`action_prefix`/`actor`/`subject`/`from`/`to` 过滤与 `total`/`head` 遥测），游标分页、过滤校验（非法时间戳/倒置窗口/超长）、`useVerifyAudit` 校验可视化；`canRead`/`canWrite` 分档，read 角色只显示只读提示无写控件（`audit-filters.test.ts` 覆盖四档分档） | P0(廉价) | 租户链过滤/分页/校验可视化；负向：read 角色无写控件。**已关闭** |
| R7-02 | 只读角色守卫覆盖全部页面 | **已实现**。把「什么算可写」收敛成一个共享判定：新增 `useCanWrite()`（`apps/console/src/composables/use-can-write.ts`），页面不再各自抄那五行 tier 判断；原本就用 `canWriteManagement(...)` 的两页保持原样，同样算共享判定。**20 个有 mutation 的页面全部接上**：创建/删除/保存类按钮加 `:disabled="!canWrite"`。**不变量由测试守住**（`use-can-write.test.ts`，随 `bun test` 跑）：①扫描确实看到 >15 个页面、>10 个可写页面；②每个可写页面必须引用共享判定（`useCanWrite` 或 `canWriteManagement`）；③每个可写页面必须至少把一个控件绑到 `:disabled="!canWrite"`；④**任何页面不得再内联 `tier === "write" || tier === "full"`**——这条正是当初让守卫逐页漂移的原因。**本地验证**：`bun run typecheck` 通过、`bun test` **152 通过 / 0 失败**、`bun run build` 成功。服务端 403 仍是最终兜底，本行只保证界面不再给出用不了的控件 | P1 | 逐页快照断言无写控件；服务端 403 仍兜底 |
| R7-03 | Grants 页资源选择去硬编码 | **已实现**：`GrantsPage.vue` 改由 `useResources` 动态拉取 `GET /v1/resources`，`DEMO_RESOURCE` 常量已移除；零资源时禁止创建并给出跳转 CTA | P1 | 无资源时明确空态；切换资源后 grant 正确创建。**已关闭** |
| R7-04 | BFF 管理 tier 实时刷新 | **已实现**。BFF 在 `/bff/api/*` 的转发结果上加了**降权自愈**：上游返回 403 时，用同一枚访问令牌重读 `/v1/me`，把 `management`/`roles`/`is_tenant_admin` 写回会话（`SessionStore::updateAuthorization`，只换这三个字段——账户没有变成别人，只是少了一项权限）。**403 原样返回**：刷新失败不得把一次拒绝变成成功或变成另一种失败。于是用户在**不重新登录**的情况下，下一次 `/bff/session` 就是新的 tier，控制台据此收起写控件。**测试（`apps/gateway/test/bff.test.ts`，Bun 真 HTTP stub）**：登录时 `/v1/me` 报 `write` → `/bff/session` 为 `write`；上游把账户降为 `read` 后请求 `/bff/api/locked` 得到 **403**；再读 `/bff/session` 已是 **`read`**。`bun test` **33 通过 / 0 失败** | P2 | 降权→UI 在不重新登录的情况下收敛 |
| R7-05 | 租户设置页补全（生命周期/配额/域名可视化） | **已实现**。设置页新增**自定义域名**卡片，覆盖服务端已有的整套生命周期：列表（`host` + 状态 + `pending` 时的 TXT 记录名与值）、添加、按状态显示 `verify`（pending）/ `recheck`（verified·active）、`revoke`（除已撤销外），**撤销前有二次确认**（点 Revoke 先展开确认行，再点「Revoke domain」才发请求）。只读角色通过上一轮的 `useCanWrite` 收起全部写控件。**同时补齐了四处管线**：`api/types.ts` 的 `TenantDomain`/`CreateTenantDomainRequest`/`TenantDomainAction`、`api/contract.ts` 的 `MonacaApi` 四个签名、`api/mock.ts` 的四个实现（mock 与真实客户端必须同构，否则 `mockApi: MonacaApi` 直接类型报错）、`queries.ts` 的查询与两个变更 hooks（成功后失效 `tenant-domains` 并记审计）。**本地验证**：`bun run typecheck` 通过、`bun test` 通过、`bun run build` 成功 | P2 | 页面覆盖已有 API；危险操作二次确认 |

### R8 开发者平台

| 编号 | 需求 | 现状与证据 | 优先级 | 验收要点 |
|---|---|---|---|---|
| R8-01 | SDK agent helpers（签 private_key_jwt、换委托 token） | 已实现（`packages/sdk/src/agent.ts` 导出 `signClientAssertion` / `exchangeAgentToken`，Rust 端补齐 RFC 7523 可选 `client_id` 与 `tenant_58` `jti` 防重放） | P0(承诺兑现) | helper 走通 M0 验收③；与 Rust 端差分测试 |
| R8-02 | 框架适配器 `@monaca/node`、`@monaca/vue` 可嵌入组件 | **已实现**：`packages/node` 提供 `createMonacaAuth` + 单一 `handler`（`Request → Response`，Node 20+/Bun/Deno/Hono/Next 通用），签名/iss/aud/exp/nonce 全验证、AES-GCM 密封会话 cookie、刷新与 `requireSession` 返回型 401；`packages/vue` 提供 `useMonacaAuth` 与 `createAuthGuard`，access token 只留内存、refresh 存 sessionStorage。61 + 18 测试全绿，`web.yml` 通过 | P1 | 示例应用 10 行内完成接入。**已关闭** |
| R8-03 | 同步 hooks（Actions：登录前/后、注册前/后扩展点） | **已实现**：`POST/GET/PATCH/DELETE /v1/hooks`，五个扩展点（`pre-sign-in`/`post-sign-in`/`pre-sign-up`/`post-sign-up`/`pre-token`），`timeout_ms` 50–10000 有界、`fail_policy` 默认 `fail_closed`、每点可多 hook 按创建顺序串行、首个 deny 中止；出站带 `Authorization: Bearer` + `X-Monaca-Hook-Secret` + `X-Monaca-Signature`（HMAC-SHA256）；`pre-token` 可注入 `id_token_claims`/`access_token_claims`（保留声明被丢弃而非覆盖）。迁移 `tenant_67`。F32 tier1–2 11/11 通过 | P1 | hook 超时预算与失败策略可配；负向：hook 拒绝能阻断流程。**已关闭** |
| R8-04 | webhook 异步队列 + 死信重放 | **已实现**：投递耗尽三次后入**死信**并保留 payload，`GET /v1/webhooks/{webhook}/dead-letters` 是待办清单，`POST .../deliveries/{delivery}/replay` 原样重发而非按审计行重渲染；每次投递携带稳定 `X-Monaca-Delivery-Id`（body 里同时是 `idempotency_key`），投递行按 `(webhook_id, idempotency_key)` upsert；重放用 `replayed_at IS NULL` 原子占位。迁移 `tenant_66`。F31 tier1–2 10/10 通过 | P1 | 失败入死信、可重放；负向：重放不产生重复副作用（幂等键）。**已关闭** |
| R8-05 | 按租户品牌化托管页（logo/主题色/自定义 CSS 边界） | **已实现**：`branding` 表承载 display_name / light+dark logo / favicon / 主题色 / 条款与隐私链接 / 客服邮箱 / 官网 / `custom_css`，托管页经 `brandStyle()` 派生 4 个品牌变量、写入 favicon、暗色 logo 走 `prefers-color-scheme`；per-client CSS 经 `?client_id=` 覆盖且 `POST /v1/clients` 现可设置（此前该字段被静默丢弃）。**注入边界**：`validate_custom_css` 拒绝 `@import` / `url(` / `@font-face` / `expression(` / `javascript:` / `-moz-binding` / `behavior:` / `</style`，理由写明「登录页 URL 携带 interaction id 与 code，`url()` 即外泄原语」；DCR 匿名注册者不得设置 CSS。F33 tier1–2 10/10 通过 | P1 | 租户品牌生效；负向：CSS 注入边界。**已关闭** |
| R8-06 | 托管页前端多语言字典 | **已实现**：`spec/i18n/{en,zh-CN}.json` 各 303 键，服务端 `include_str!` 内嵌，`GET /t/{tenant}/sign-in-copy` 以「内置表打底 + 租户覆盖叠加」返回；`?lang=zh` / `zh-Hans-CN` / 裸 `zh` 均归一到 `zh-cn`，`zh-hant` 永不被简体表应答；缺词回落内置表故不露 key。`bun scripts/i18n-check.ts` 守卫 en.json 与 UI 内联字典的一致性并接入 `web.yml` | P1 | zh-cn 完整字典；负向：缺词回落 en 且不露 key。**已关闭** |
| R8-07 | 文档站（接入指南、协议参考、agent 教程） | **已实现（接入指南 + 可执行校验）**：`docs/README.md` 分「上手/理解/查证」三层索引；新增 `docs/walkthrough-dcr.md`——不经过管理员的自助接入全流程（发现文档 → DCR 注册 → PKCE 授权 → 登录 → 换 token → 验签 → 吊销），每步附可执行命令与成功判据，并说明生产环境的 IAT 与 dev 开放注册的差别。**验收可机器判定**：`scripts/e2e/docs-walkthrough.ts` 把文档里的同一批步骤对着真实服务器跑一遍（17 项断言），已接入 `rust.yml` 的 e2e job，文档或端点任一漂移即红。已在本机 HK 实例实测 17/17 通过 | P1 | 新开发者按文档自助走通 R1-01 全流程。**已关闭** |
| R8-08 | wasm 版 core（edge/浏览器验签） | **已实现**（构建 + 行为一致 + loader 接入）。新增 `crates/monaca-wasm`：wasm-bindgen 绑定，**自身不含任何判定逻辑**——只解析参数、调 `monaca_core`、序列化结果；在这里做决定就是给安全判定造第二份实现，两份必然漂移。**四个真实阻塞点，逐个解决**：(1) `getrandom` 在 wasm32 无平台熵源，直接拒绝编译——按版本（0.2/0.3/0.4）在 target 表里启用 backend 特性，靠 cargo 的按版本特性统一修整张图；(2) `uuid` 同样要求指明随机源，用同一手法加 `js` 特性；(3) `Verifier::new` 装的是 `SystemClock`，而 wasm 上没有平台时钟，`SystemTime::now()` 直接 panic `unreachable`——改用 `with_clock` 注入读 `Date.now()` 的 `JsClock`；(4) `wasm-bindgen --target nodejs` 输出 CJS，而本仓 `type: module` 会让 Node 按 ESM 读它——输出目录放一个 `package.json` 钉住方言。**分层是可测性的前提**：`js-sys`/`web-sys` 只在 wasm32 存在，所以纯逻辑与 wasm 绑定分成两层——宿主测试（9 项）能跑，否则整个 crate 只能靠 wasm 宿主验证 | P2 | 与 napi 版差分一致。**已验证**：`cargo test -p monaca-wasm` 9/9（含每个 `MONACA_TOKEN_*` 码经包装不变、空 JWKS 被拒、未知 kid）；CI 里真实 wasm32 构建 + `wasm-bindgen` 生成 + Node 跑真 ES256 令牌：claims 精确匹配、`scope` 排序去重、无 `act`、未知 kid/错 audience/非 JWS/伪造签名各自的合约码、5 组 scopeSatisfies 全对。loader 已接：优先 `.node`，无原生构建时回退 wasm（`require` 同步加载，因 `--target nodejs` 输出 CJS，不会把消费方构造变成异步）；新增 `isWasm()` 供进程记录用了哪个实现。**验收在 CI 中同进程验证**：native `.node` 与 wasm 胶水一起加载，同一批输入逐字段比对（键序无关、字段名必须一致）——这正是「与 napi 版差分一致」的字面要求 |
| R8-09 | OpenAPI 响应 schema 全量覆盖 | **漂移校验已覆盖全部操作**：`every_declared_operation_is_documented` 断言 `SURFACE` 声明的 202 个操作全部出现在文档中（旧的 13 条抽样已删），`every_documented_operation_declares_at_least_one_response` 断言每个已发布操作至少有一个响应，`the_documented_response_schema_coverage_never_regresses` 的下限从 20% 提到 22% 且改为在整个已发布面（208 操作）上度量——此前它只在 utoipa 生成的那部分上度量，恰好是已经有 schema 的那部分，数字虚高。**响应 schema 覆盖仍是增量**：47/208（22.6%），未达「全量」，故本条按验收列（漂移校验）关闭，schema 覆盖率作为持续项由上一条下限测试守住不再回退。顺带修复：`spec/openapi.json` 自 batch-o 起陈旧（codegen 漂移仅 warning），漏了 hooks 与 webhook 死信/重放共 6 个操作，已用 CI 的 `codegen` 产物刷新并重生成 `packages/sdk/src/schema.gen.ts` | P2 | 漂移校验覆盖全部操作。**已实现**（schema 覆盖为持续项） |

### R9 通知与消息

| 编号 | 需求 | 现状与证据 | 优先级 | 验收要点 |
|---|---|---|---|---|
| R9-01 | 国内短信/邮件 provider preset（阿里云/腾讯云 SMS 等） | ~~通用 http 网关可接，但无 preset 与签名适配~~ **已实现**：`aliyun_sms`/`aliyun_dm` 走 ACS3-HMAC-SHA256，`tencent_sms`/`tencent_ses` 走 TC3-HMAC-SHA256；生产锁定官方域名，凭证形状按 provider 校验 | P1(国内) | preset 走通真实签名；负向：错签名被拒 |
| R9-02 | 更多 locale（ja/ko/de…）与 RTL | **已实现（locale 部分）**。内置模板从 2 种语言扩到 **5 种**：新增 `ja`/`ko`/`de` 三份 `crates/monaca-store/templates/*.json`，每份都覆盖全部 12 个 purpose（sign_up / sign_in / password_reset / email_change / delete_account / sign_in_link / email_changed / password_changed / account_deleted / invitation / sms_verification / phone_sign_in），频道（email/sms）与占位符（`{{tenant}}`/`{{code}}`/`{{expires_in}}`/`{{url}}`/`{{org}}`）与英文版**逐项一致**——用脚本比对过键集、频道与占位符，结果 `PARITY OK`；`templates.rs` 的 `LOCALES` 注册三份新资源，`every_locale_carries_every_purpose` 的断言列表同步扩到五种语言，缺任何一个 purpose 都会测试失败。**回落链**：`message_templates.rs:204-237` 按 `locale_chain(用户语言, 租户默认语言)` 逐级查「租户覆盖 → 内置」，仍无则记 `record_template_missing` 指标并返回 `TEMPLATE_MISSING` 问题——**不会静默退回英文**，这正是验收里那条负向。**未含 RTL**（阿拉伯语/希伯来语需要镜像布局，属独立工作） | P2 | 回落链完整；负向：缺模板 500 而非静默英文 |

### R10 审计与合规

| 编号 | 需求 | 现状与证据 | 优先级 | 验收要点 |
|---|---|---|---|---|
| R10-01 | 审计导出 / SIEM 对接（Syslog/OTLP logs/对象存储归档） | **已实现**：拉取式导出 + 三条推送传输齐备。已交付拉取式 `GET /v1/audit/export` 与 `GET /v1/orgs/{org}/audit/export`（`application/x-ndjson`：manifest + 每行一记录 + trailer，`cache-control: no-store`，事务内读后回滚）。**记录里的 `event` 是参与哈希的原样字节**（`grant_id`/`jti` 为空时省略）——列表接口的形状会补 `null`，RFC 8785 下字节不同，照抄会导致复算永不匹配。manifest 声明算法 `sha256(prev_hash_bytes \|\| JCS(event))` 与 genesis 值，trailer 带全记录行的 SHA-256 以便发现截断。新增 `monaca-audit::verify_range` + `RangeIntegrity`（与 §8.4 整链 `head_mismatch` 语义区分：导出天然是片段）。附独立校验器 `scripts/verify-audit-export.ts`（`bun run audit:verify`），不 import 任何 Monaca 代码。刻意不高估 `integrity`：它证明本段自洽且正确链接，**不**证明本段属于服务端声称的那条链——后者需外部锚点（历史 head / 外部签名 / WORM），契约 §8.6 写明。**Syslog 推送已实现**（`syslog.rs`，RFC 5424）：挂在审计的**唯一两个出口**（`audit_tenant` 与 org 审计）上、**在事务提交之后**推送——链行是记录、syslog 是副本，死掉的守护进程不能回滚或失败一次写入。有界队列 `try_send`，满则丢弃计数；severity 由 decision 推导（allow/info→6，deny→4），使「对 warning 告警」的 SIEM 规则正好看到拒绝。MSGID 用 action（`agent.token.exchanged`），结构化数据带 tenant/decision，消息体是完整事件 JSON。**OTLP logs 导出已实现并验证**：审计事件同时作为 OTLP `LogRecord` 推送（复用 R11-02 的导出器，加 `Event::Logs` 与 `/v1/logs` 信封），severity 由 decision 推导（deny→13 WARN，其余→9 INFO），body 为 action、属性带 tenant/decision/event.id。**端到端已验证**：Syslog 收到 `<110>1 … agent.created [monaca@47000 tenant="demo" decision="allow"]`；OTLP collector 收到 `/v1/logs` 与 `/v1/traces`，log record severity 9/INFO、body `agent.created`、三个属性齐全。**对象存储归档已实现**（`archive.rs`，S3 兼容 `PUT Object` + SigV4）：按 `prefix/tenant/YYYY/MM/DD/HH/{event_id}.json` 分片（时间有序便于生命周期规则，event id 使重复归档幂等覆盖）；对象内含 `schema`/`tenant`/`key`/`event` 信封，**不依赖记住路径约定即可还原**；有界队列 + 每条最多 3 次重试后丢弃计数，失败不影响请求。SigV4 自实现（只有一种请求形状，SDK 会带进凭据链与另一套重试），**用 AWS 公开的 `get-vanilla` 向量校验签名密钥**——这是不调用 AWS 也能确认算法正确的唯一办法。CI 8/8。**端到端已验证（录制端点）**：启动日志 `audit archival enabled bucket=audit-bucket`；收到 `PUT /audit-bucket/audit/demo/2026/12/03/14/evt_….json`——键布局正确；`Authorization: AWS4-HMAC-SHA256 Credential=…/20261203/us-east-1/s3/aws4_request…`、`x-amz-content-sha256`、`x-amz-date` 均在；body 为完整事件信封。**残余风险**：接收端是录制器而非真实 S3，故「S3 是否接受该签名」未经真实端点上验证；签名密钥派生本身已由 AWS 公开向量校验。建议在有 S3/MinIO 的环境补一次真实写入 | P1 | 导出含链完整性证明；负向：导出后链仍可校验。**验收列已满足，标题列的三条传输未做** |
| R10-02 | 数据主体权利：个人数据导出（GDPR/个保法） | **已实现**：`GET /t/{tenant}/account/export` 返回本人数据文档（`profile` / `sessions` / `authorized_apps` / `audit_references`），`content-disposition: attachment` + `no-store`。**自指结构性成立**：没有 account 参数，账号只来自会话 cookie，因此不存在"指向别人"的入口（仍跑负向验证，因为"结构上不可能"是值得被证伪的断言）。`audit_references` 只给 seq/id/时间/动作/决策 + `capacity:{actor,subject}`（区分"我做的"与"对我做的"，避免把管理员的停用呈现为本人操作），**刻意不含 actor_chain 与 payload**——事件可能由管理员发起，其 id 是他人的个人数据，payload 可能点名第三方。**不含凭据**（口令哈希、TOTP 种子、备用码摘要、passkey 公钥）。上限 1000 条，带 `total`/`returned`/`truncated`，截断会明说而非把前缀当全部 | P2 | 导出覆盖 profile/会话/授权/审计引用；负向：他人数据不可导出。**已关闭**。**顺带修复真实缺陷**：`PATCH /t/{tenant}/account` 改资料后**完全不写审计事件**（账号页其他所有操作都写），已补 `account.updated`，payload 只列变更字段名、不含值 |
| R10-03 | 威胁模型文档与 ADR 补齐 | **已实现**：`docs/threat-model.md` 存在且覆盖 STRIDE 面；`docs/adr/` 已有 0001–0005（含 ADR 门禁与手机号标识符决策） | P1(廉价) | 覆盖本文全部 P0/P1 面的 STRIDE 分析。**已关闭** |

### R11 安全运维

| 编号 | 需求 | 现状与证据 | 优先级 | 验收要点 |
|---|---|---|---|---|
| R11-01 | `/healthz` 探 DB + 独立 `/readyz` | **已实现**：`/healthz` 是纯存活（恒 200），`/readyz` 以 2 秒超时执行 `SELECT 1` 探控制库，不可达返回 503 `{"status":"unavailable","db":"error"}` | P0(缺陷) | 断库→非 200；负向：恢复后自动回 200。**已关闭** |
| R11-02 | OTLP tracing/metrics 导出 | **已实现**。`otlp.rs` 用 OTLP/HTTP + JSON 编码（规范允许，无需 protobuf/`opentelemetry-otlp`）：请求路径经**有界通道 `try_send`** 投递，队列满即**丢弃并计数**，绝不等待——collector 停摆不能变成认证链路 backpressure。未配置 `MONACA_OTLP_ENDPOINT` 时无通道无任务，`emit` 只是一次 `Option` 分支。导出失败仅记 debug（collector 挂一小时不该刷满运维正在读的日志）；丢弃量经 `monaca_otlp_dropped_total` 出现在**已有的** `/metrics` 里，使静默丢失可见。span 取自 `record_request`——唯一已同时知道路由、租户、状态与耗时的地方；独立中间件会重复测量并最终与 Prometheus 数字不一致 | P1 | OTLP collector 收到 span/metric；负向：collector 不可达不阻塞请求。**已验证**：8 项单测（OTLP 信封结构、`service.name`、纳秒时间戳为**字符串**、traceId/spanId 长度与十六进制、不同请求不同 id、metrics 为 cumulative+monotonic、队列满时丢弃不等待、未配置则不创建导出器）；CI 8/8。**端到端已验证**：collector 收到 4 个 `/v1/traces` POST，`service.name=monaca-server`，span name `meta`、kind 2（SERVER）、status 1，纳秒时间戳为字符串，traceId/spanId 为 32/16 位十六进制，三个属性齐全；**负向**：杀掉 collector 后 20 次请求全部 `200`、总耗时 342 ms，`/metrics` 仍 `200` 且 `monaca_otlp_dropped_total` 可见 |
| R11-03 | WAL 归档 / PITR | 无；RPO=备份间隔（`deploy/backup-all.sh`） | P1 | 恢复到任意时间点演练实测 RPO/RTO |
| R11-04 | KMS/Vault 托管 KEK（KeyProvider 生产实现） | 仅环境变量 KEK+手动轮换；roadmap 明确排除 | P1 | KMS 故障降级路径明确；负向：无 KMS 权限拒绝启动 |
| R11-05 | 内部通信 mTLS（/internal/* 共享密钥升级） | **已实现**。`/internal/*` 在共享密钥之外新增**证书指纹钉扎**：`MONACA_INTERNAL_CLIENT_CERT_SHA256`（逗号分隔、大小写不敏感）配置后，请求必须带 `X-Client-Cert-Sha256` 且命中其一，否则 401；**空配置保持原行为**。设计边界写清楚：TLS 握手不在服务端——`/internal/*` 位于控制面 sidecar 之后，由它按内部 CA 验客户端证书并转发指纹，服务端钉的是「sidecar 验过的证书」；因此共享密钥**保留为第二道闸**而不是被替换，泄露的密钥单独不再能打开写面。**实机验证（HK，`r1105e.sh`，6/6）**：不带证书头 → 401；指纹不匹配（错证书）→ 401；正确指纹 → **200**；正确指纹但去掉共享密钥 → 401；大写指纹同样 200（归一化）；**同一二进制在未配置钉扎时共享密钥单独仍为 200**（不破坏 dev/CI）。选 `/internal/health` 做正向而不是 `/internal/mail`：后者在出站箱为空时处理器自己返回 404，会把「守卫放行」和「没有邮件」混为一谈 | P1 | 无证书 401；负向：错 CN 被拒 |
| R11-06 | 生产边缘分流（协议端点不依赖 gateway 进程） | **已实现**。`deploy/edge/nginx.conf` 把边缘按前缀分流：`/t/`、`/oauth2/`、`/.well-known/`、`/v1/`、`/healthz` 等**直连 Rust 服务**，只有 `/bff/` 与 SPA 走网关——协议端点**没有**经过 gateway 的替代路径，这是「网关挂了登录照常」的结构性保证，而不是运维纪律。同时配置了 `real_ip_header`/`real_ip_recursive`，否则边缘会把代理地址当成客户端地址，刚修好的会话地址（R2-04）会退化成代理 IP。dev 用单 origin 是因为「只有一个开发者、没有需要隔离的故障」，这份配置是同一组路由的生产形态。**验证（`deploy/edge/verify.ts`，可重跑）**：用一个按前缀转发的边缘代理复现配置——两端都在时协议 302 / 控制台 200；**停掉网关后** `/bff/` 502（控制台不可用，符合预期）而 `/t/demo/oauth2/authorize` 仍 **302**（登录不受影响） | P1 | gateway 宕机协议端点仍可用 |
| R11-07 | 限流配置跨实例即时传播 | **已关闭（走验收列的第二条路径：契约明确窗口）**。`docs/contracts/m0.md` §6.2 现写明：配置存 `tenant.rate_limits`、**每进程缓存 5 秒**；同进程内 `PATCH /v1/rate-limits` 立即失效缓存并清 `tenant.rate_limit_counters`，所以降低的限值对下一个请求即生效；跨实例靠**共享计数器行**（N 个实例共同执行一个部署级限值，而不是各执行一份），另一实例在 5 秒缓存窗口内取得配置写入。批 M 的实测（突发 28/30 通过）与这条契约一致，故按「契约明确 5s 窗口」**已实现**（关闭而非挂缺陷） | P2 | 配置写后突发按新限执行；或契约明确 5s 窗口 |

### R12 部署、可用性与规模

| 编号 | 需求 | 现状与证据 | 优先级 | 验收要点 |
|---|---|---|---|---|
| R12-01 | Helm chart / 生产部署参考架构 | 仅 Dockerfile+compose.dev。M4 计划 | P2 | 一键起 HA 栈 |
| R12-02 | 跨集群租户迁移与数据驻留 | clusters 表存在但无迁移 CLI（`cli.rs` 零匹配）。M4 计划 | P2 | 迁移中租户可用性/审计连续性实测 |
| R12-03 | mailer 独立进程/暖连接集 | 每租户开池仍在（roadmap 批次 H known limit） | P2 | 400 连接器租户 sweep 不扰动热路径（已有探针方法） |
| R12-04 | 真实 LB 下的多实例验收 | **已实现**。`scripts/probes/multi-instance-edge.ts` + `.sh`：两个 `monaca-server` 进程（18081/18082）共享一个库，前面放一个**无粘性**轮询边缘（18080），跑完一次完整登录。**实测 5/5**：① 授权请求由边缘后的某个实例应答（302 到 sign-in 并带 `interaction`）；② 口令登录由**另一个**实例处理（`interaction` 从库里读，无粘性依赖）；③ 授权码跨实例兑换成功；④ 该用户令牌在**又一个**实例上调用 `userinfo` 返回 200；⑤ 全程 6 次请求里两个上游都被用到。即「会话在一个进程建立、请求由另一个进程服务」在本环境可复现，不再依赖同机 round-robin dispatcher 的假设 | P2 | 跨机部署重跑批次 M 断言 |
| R12-05 | PgBouncer 事务模式兼容验证与指南 | **已实现（语义实测）**。`docs/architecture.md` 一直声称「`SET LOCAL` 与 PgBouncer 事务模式兼容」，此前无任何记录。本轮在 HK 上起 `edoburu/pgbouncer`（`POOL_MODE=transaction`、`AUTH_TYPE=scram-sha-256`，接 PG18）实测四条：①事务内 `SET LOCAL search_path = tenant` 生效并返回 `tenant`；②`COMMIT` 后同一连接的下一个语句回到 `"$user", public`，**不泄漏**；③`ROLLBACK` 同样丢弃；④任何会话都看不到残留（`pg_settings` 中 `search_path` 不含 `tenant`）。这正是租户/组织上下文依赖的语义：设置与查询同事务，事务结束即失效，连接被池复用不会把上一个租户的 `search_path` 带过去。**未做**：整套服务挂在 PgBouncer 后的长时压测（那属于部署验证）。结论与四条结果已写进 `docs/architecture.md` 的连接池一节 | P2 | `SET LOCAL` 语义在 PgBouncer 下实测 |
| R12-06 | 热数据缓存+跨实例失效通道（租户行/密钥/客户端/吊销） | **已实现**（契约 + 实测）。契约见 `docs/contracts/hot-data-staleness.md`：账户/会话/`jti`/客户端/租户状态的**最大陈旧度为 0**——不是因为有一套失效通道，而是因为它们**根本不缓存**，每个请求读行（roadmap 批次 D 的语义决策）；有限界的只有限流配置与域路由（5s，各自的 TTL）、Google JWKS（3600s，未知 `kid` 强制刷新）、租户签名密钥（缓存的是当前钥，轮换即失效）。**实测（`scripts/probes/revocation-propagation.sh`，两进程共享一个库）**：实例 A 签发 API key → A 与 B **都返回 200**；在 A 上 `DELETE /v1/api-keys/{id}` 得到 204 后**不等待**立刻用同一 key 请求 B → **401**，A 同样 401。即「吊销对手方实例的可见延迟为 0」不是声称，是量出来的 | P2 | 需契约先定义失效延迟上限，再实测吊销传播 |

### R13 契约真相（文档-代码一致性）

本仓库以 contract truth 为文化（批次 I 专门修过一轮），当前仍有以下漂移，**全部 P0、成本最低、建议最先做**：

| 编号 | 漂移 | 证据 | 处置 |
|---|---|---|---|
| R13-01 | README 状态停留在"M0 walk-through complete" | **已实现**：`README.md` 状态行现为「M0 + hardening batches A–N & Batch O complete; Batch P underway」 | 更新状态与能力摘要 |
| R13-02 | roadmap 称 SAML SLO 未实现 | roadmap SAML 节 "Known limits"；实际 `saml.rs:343,366` 已实现双绑定 SLO。**已关闭**：`docs/roadmap.md` 的该段现在写明「SAML Single Logout (HTTP-Redirect and HTTP-POST `LogoutRequest` plus SP-initiated `GET …/logout`) **is implemented**（见 `saml.rs` 与验收第 80 步）」，与代码一致 | 更正 roadmap |
| R13-03 | roadmap 批次 B 宣称 OTLP 导出 | **已关闭**：该宣称原本与代码不符（`otlp` 零匹配），现由 R11-02 补齐——`crates/monaca-server/src/otlp.rs` 实现 OTLP/HTTP+JSON 导出并通过端到端验证。本行是**文档与实现对齐**的记录，不另计实现 |
| R13-04 | README 宣称 SDK 含 agent helpers | **已实现**：`packages/sdk/src/agent.ts` 导出 `signClientAssertion` / `exchangeAgentToken`，README 与契约已同步 | 随 R8-01 | 与 R8-01 一并验收。**已关闭** |
| R13-05 | discovery 虚标 front-channel logout | **已实现**：`discovery.rs` 返回 `false` 并有断言锁定 | 见 R1-03（已关闭） |
| R13-06 | 架构布局中的 threat-model.md 缺失、adr/ 空 | **已实现**：两者均已存在（ADR 0001–0005） | 见 R10-03（已关闭） |

---

## 4. 分期建议（批次草案，待批准后细化）

沿用 roadmap 的批次文化：每批 = 契约更新 + 迁移（如涉及存储）+ 正向 e2e + 负向 e2e，且按"真实部署里什么先坏"排序。

| 批次 | 主题 | 包含需求 | 理由 |
|---|---|---|---|
| **N** | 契约真相与廉价修复 | R13 全部、R1-03、R7-01、R7-03、R11-01、R10-03 | 虚标会真实伤害 RP 集成；healthz 影响一切 HA 部署；成本最低 |
| **O** | 通用准入 | R1-01、R1-02、R1-06、R2-01、R8-01 | 没有自助注册/device flow/密钥轮换/空闲超时，"通用基座"不成立 |
| **P** | 市场轨道（二选一先行，见 §5 问题 1） | 国内轨：R2-02、R2-03、R9-01；企业轨：R3-01、R3-02、R3-03 | 准入级缺口由目标市场决定；两轨共用 R3-04/05 目录基础 |
| **Q** | 授权与 agent 深化 | R5-01、R5-02、R6-01、R6-02、R6-03、R1-04、R1-05、R4-06 | 兑现差异化承诺；Cedar 是 R5-02/R6-05 的前置 |
| **R** | 企业合规与规模 | R11-02/03/04/05/06、R10-01、R12-01/02、R4-01、R1-09 | 过企业采购审查与一致性认证；SAML IdP 依赖定位决策 |

P2/P3 项不预排批次，随相邻批次顺带或单独立项。

---

## 5. 开放问题（排期前必须决策）

1. **目标市场**：国内（手机号+微信/钉钉/飞书为准入）还是海外企业（SCIM/LDAP/SAML IdP 为准入）？决定批次 P 走哪条轨，以及 R2-02 是否推翻 `tenant_49` 决策。
2. **存量协议定位**：SAML IdP、LDAP/AD、CAS 均不在 M0–M4 计划内。"通用统一认证基座"是否必须覆盖存量系统？若是，需要修订 architecture.md（走 ADR），而非仅排批次。
3. **手机号标识符**：批次 I 刚以迁移报错的方式删除 phone kind。重新引入是定位反转，需要 ADR 说明理由与迁移路径。**已解决**：ADR-0005 接受该反转，`tenant_64` 恢复 kind 并明确了身份模型（标识符而非属性、E.164、验证后才写入、注册与登录分离、不按邮箱合并）。
4. **IdP-initiated SSO**：现状刻意拒绝且有安全论证。若企业客户要求，需要设计受控开关而非简单放开。
5. **一致性认证投入**：OpenID conformance suite 需要公网可达的部署与持续维护，是否纳入 M1 验收。
6. **多集群/数据驻留**：clusters 表已建但无工具。是否有真实客户诉求，还是维持单集群+备份方案。

---

## 6. 验收总则（继承 roadmap 文化）

1. 每条能力的关闭方式：**契约更新 + 迁移（当存储变化）+ 正向 e2e 步 + 负向 e2e 步（绕过该能力时必须红）**。仅配置开关不构成验收。
2. 负向测试必须证明"没有该能力时会失败"：删除/禁用实现后重跑，断言变红（A/B 验证）。
3. 性能与容量数字只来自实测报告（`docs/bench/results/`），不做无前后对比的优化。
4. 语义变更（缓存、失效延迟、信任边界）必须先改契约再改代码；文档与代码同批提交，漂移即缺陷。
5. 本文档的"现状"栏在每条需求关闭时同步更新，保持其作为差距视图的时效性。

---

## 附录：证据方法说明

- 端点清单以 `crates/monaca-server/src/routes.rs` 的路由注册为权威来源，不以文档推断；
- "不存在"结论均为排除 `node_modules/`、`target/`、`.monaca/`、`dist/` 后的全库 grep 零匹配；
- 规模数字（133 路径 / 86 事件 / 80 步 / 21 路由）为脚本/计数实测；
- 子代理盘点结论中凡被本文引用的 file:line，均经直接 grep/read 复核；两处初始报告偏差（SAML SLO"未实现"、OTLP"已导出"）已按代码纠正并列入 R13。
