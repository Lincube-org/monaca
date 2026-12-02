# Walkthrough — 自助接入（R1-01 全流程）

一个从未接触过 Monaca 的开发者，**不经过平台管理员**，从零走到「用户登录成功、拿到并校验 ID
token、最后吊销」。这就是 R1-01 的验收标准，本文是它的可执行版本：每一步下面的命令都能直接
跑，`scripts/e2e/docs-walkthrough.ts` 会把同样的步骤跑一遍并在 CI 里断言 —— 文档写错或服务端行为
变了，脚本先红。

前置只需要两样：一个 tenant slug（下面用 `demo`）、一个能登录的测试账号。**在生产环境**，注册还
需要一个由租户管理员签发的 Initial Access Token（IAT，就是该租户的管理令牌）；`MONACA_ENV=ci`
或开放的开发实例默认不需要 —— 先把流程走通，再谈生产。

```bash
export BASE=http://localhost:8080
export TENANT=demo
export EMAIL=admin@demo.localhost      # 你的测试账号
export PASSWORD=monaca-dev-password    # 它的密码
```

---

## 1. 先读发现文档

不要硬编码端点。发现文档是唯一的真相来源，它也告诉你这个租户支持哪些能力。

```bash
curl -sS "$BASE/t/$TENANT/.well-known/openid-configuration" | jq '{issuer, registration_endpoint, token_endpoint, jwks_uri, code_challenge_methods_supported}'
```

**成功判据**：`issuer` 等于 `"$BASE/t/$TENANT"`，`registration_endpoint` 存在，
`code_challenge_methods_supported` 含 `"S256"`。若 `issuer` 对不上，说明你连错实例了。

## 2. 注册一个客户端（DCR，RFC 7591）

公开客户端（无 secret）适合 SPA/CLI。`redirect_uri` 必须**逐字节**等于之后回调时发送的值。

```bash
curl -sS -X POST "$BASE/t/$TENANT/oauth2/register" \
  -H 'content-type: application/json' \
  -d '{
    "client_name": "my-first-app",
    "redirect_uris": ["http://127.0.0.1:8765/callback"],
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"],
    "token_endpoint_auth_method": "none",
    "scope": "openid profile email"
  }'
```

**成功判据**：`201`，响应体含 `client_id`（`cli_…`）。公开客户端没有 `client_secret`。
生产环境这一步需要 `-H "authorization: Bearer $IAT"`，否则 `401 invalid_client`。

记下 `CLIENT_ID`。

## 3. 发起授权（PKCE）

生成 verifier 与它的 S256 challenge。verifier 只留在你这边，上线的只有 challenge。

```js
// pkce.mjs
import { createHash, randomBytes } from "node:crypto";
const b64url = (b) => b.toString("base64url");
const verifier = b64url(randomBytes(32));
const challenge = b64url(createHash("sha256").update(verifier).digest());
const state = b64url(randomBytes(16));
console.log(JSON.stringify({ verifier, challenge, state }));
```

浏览器打开：

```
$BASE/t/$TENANT/oauth2/authorize?response_type=code
  &client_id=$CLIENT_ID
  &redirect_uri=http://127.0.0.1:8765/callback
  &scope=openid%20profile%20email
  &state=$STATE
  &code_challenge=$CHALLENGE
  &code_challenge_method=S256
```

**成功判据**：`302` 到托管登录页，`Location` 里带 `interaction=<iid>`。

> 用 `plain` 代替 `S256` 会被本服务拒绝。`plain` 等于放弃了 PKCE 的全部作用。

## 4. 用户登录

登录页把用户提交到 interaction 端点（页面替你做，脚本里直接调用）：

```bash
curl -sS -X POST "$BASE/t/$TENANT/interaction/$IID/sign-in" \
  -H 'content-type: application/json' \
  -d "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\"}"
```

**成功判据**：`200`，响应里有 `redirect_to`，其 query 带 `code` 与回显的 `state`。
若返回 `mfa_required` 就先走 `/mfa/verify`，返回 `consent_required` 就先走 `/consent`。

## 5. 换 token

```bash
curl -sS -X POST "$BASE/t/$TENANT/oauth2/token" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=authorization_code' \
  --data-urlencode "code=$CODE" \
  --data-urlencode 'redirect_uri=http://127.0.0.1:8765/callback' \
  --data-urlencode "client_id=$CLIENT_ID" \
  --data-urlencode "code_verifier=$VERIFIER"
```

**成功判据**：`200`，含 `access_token` 与 `id_token`。授权码是**一次性**的，重放是 `400`；
verifier 与 challenge 不匹配也是 `400`。

## 6. 校验 ID token（不是解码）

```js
// verify.mjs —— jose 会拉 JWKS、按 kid 选键、校验 ES256/iss/aud/exp
import { createRemoteJWKSet, jwtVerify } from "jose";
const jwks = createRemoteJWKSet(new URL(`${process.env.BASE}/t/${process.env.TENANT}/.well-known/jwks.json`));
const { payload } = await jwtVerify(process.env.ID_TOKEN, jwks, {
  issuer: `${process.env.BASE}/t/${process.env.TENANT}`,
  audience: process.env.CLIENT_ID,
  algorithms: ["ES256"],
});
console.log(payload.sub, payload.email, payload.org);
```

**成功判据**：`jose` 不抛错，`sub` 是 `acc_…`。

> 只 `atob` 解 payload 而不验签，等于什么都没证明 —— 任何人都能造一个形状相同的 JSON。
> `algorithms` 必须钉死 `ES256`：不钉死，`alg: none` 或「用公钥当 HMAC 密钥」的 token 会被接受。

## 7. 吊销

```bash
curl -sS -X POST "$BASE/t/$TENANT/oauth2/revoke" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode "token=$ACCESS_TOKEN" \
  --data-urlencode "client_id=$CLIENT_ID"
```

**成功判据**：`200`（RFC 7009 对未知 token 也回 200，不泄露其是否存在）。随后用
`/t/$TENANT/oauth2/introspect` 查同一个 token，应得 `"active": false`。

---

## 常见错误

| 现象 | 原因 |
|---|---|
| 授权端点 `400` | `redirect_uri` 与注册值不是逐字节相同 |
| token 端点 `400 invalid_grant` | verifier 与 challenge 不符，或授权码已被用过 |
| token 端点 `401 invalid_client` | 公开客户端却发了 Basic 认证，或 DCR 缺 IAT |
| `403 MONACA_INSUFFICIENT_SCOPE` | 请求的 scope 未被账号的角色授予 |
| 校验时 `unknown kid` | 用的是过期的 JWKS；重新拉一次，别缓存太久 |

## 走完之后

- [Node quickstart](./quickstart-node.md) —— 用 `@monaca/node` 把这个流程压成两行
- [Vue quickstart](./quickstart-vue.md) —— 浏览器端 PKCE 与路由守卫
- [契约 §6](./contracts/m0.md) —— 每个端点、请求/响应形状与错误码
