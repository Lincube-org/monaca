# Quickstart — Node

This walks a Node script from zero to a verified ID token in about ten minutes. It assumes a
running Monaca instance and the bootstrap tenant; replace `http://localhost:8080` and the tenant
slug with yours.

The flow is plain OIDC authorization code + PKCE. Nothing here is Monaca-specific until the last
step, which shows the typed SDK.

---

## 1. Create a client

A public client (no secret) is the right shape for a CLI or a script that cannot keep one. The
redirect URI must match exactly what the client will send — a mismatch is a `400` at the authorize
endpoint, never a silent redirect.

```bash
curl -sS -X POST http://localhost:8080/v1/clients \
  -H "authorization: Bearer $MONACA_ADMIN_TOKEN" \
  -H "content-type: application/json" \
  -d '{
    "name": "my-cli",
    "kind": "public",
    "redirect_uris": ["http://127.0.0.1:8765/callback"],
    "scopes": ["openid", "profile", "email"]
  }'
```

The response carries `client_id`. Keep it; a public client has no secret to lose.

## 2. Send the user to authorize

Generate a PKCE verifier and its S256 challenge. The verifier never leaves your process; only the
challenge goes on the wire.

```js
import { createHash, randomBytes } from "node:crypto";

const verifier = randomBytes(32).toString("base64url");
const challenge = createHash("sha256").update(verifier).digest("base64url");
const state = randomBytes(16).toString("base64url");

const url = new URL("http://localhost:8080/t/demo/oauth2/authorize");
url.searchParams.set("response_type", "code");
url.searchParams.set("client_id", process.env.MONACA_CLIENT_ID);
url.searchParams.set("redirect_uri", "http://127.0.0.1:8765/callback");
url.searchParams.set("scope", "openid profile email");
url.searchParams.set("state", state);
url.searchParams.set("code_challenge", challenge);
url.searchParams.set("code_challenge_method", "S256");

console.log(url.toString()); // open this in a browser
```

Keep `verifier` and `state` for step 3. Comparing `state` on the callback is what stops a
cross-site request from completing the flow with somebody else's code.

## 3. Redeem the code

The callback lands on your redirect URI with `?code=…&state=…`. Check `state`, then exchange the
code. The exchange is the only step that needs the verifier.

```js
const tokenResponse = await fetch("http://localhost:8080/t/demo/oauth2/token", {
  method: "POST",
  headers: { "content-type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: "http://127.0.0.1:8765/callback",
    client_id: process.env.MONACA_CLIENT_ID,
    code_verifier: verifier,
  }),
});

if (!tokenResponse.ok) {
  // RFC 9457 problem+json; `monaca_error_code` names the reason.
  throw new Error(await tokenResponse.text());
}
const tokens = await tokenResponse.json();
// tokens.access_token, tokens.id_token, tokens.refresh_token (only with offline_access)
```

An authorization code is single-use. Replaying one is a `400`, and so is a verifier that does not
hash to the challenge.

## 4. Read the claims

The ID token is a JWS signed with ES256. For a local check, fetch the tenant's JWKS and verify; in
production your library does this, and it must reject an unknown `kid` rather than skip the check.

```js
const jwks = await (await fetch("http://localhost:8080/t/demo/.well-known/jwks.json")).json();
const [, payload] = tokens.id_token.split(".");
const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
console.log(claims.sub, claims.email, claims.org);
```

> Verifying the signature is not optional. Decoding without verifying proves nothing about who
> signed the token, and any client can mint a matching body.

## 5. Use the typed SDK

`@monaca/sdk` is a typed `openapi-fetch` client generated from `spec/openapi.json`, so a path that
is not in the contract does not compile. It is for the **management** API (`/v1`), which needs a
`monaca:admin` token, not the end-user token from step 3.

```js
import { createMonacaClient } from "@monaca/sdk";

const monaca = createMonacaClient({
  baseUrl: "http://localhost:8080",
  token: process.env.MONACA_ADMIN_TOKEN,
});

const { data, error } = await monaca.GET("/v1/accounts", {
  params: { query: { limit: 10 } },
});
if (error) throw new Error(JSON.stringify(error));
console.log(data.items.map((account) => account.email));
```

An **API key** works in the same place as the admin token, and is the right credential for a script
that should not hold a user's token:

```bash
curl -sS -X POST http://localhost:8080/v1/api-keys \
  -H "authorization: Bearer $MONACA_ADMIN_TOKEN" \
  -H "content-type: application/json" \
  -d '{"name": "nightly-report", "scopes": ["management:read"], "access": "read"}'
# → {"id":"akey_…","key":"mon_…"}  — the key is shown once
```

A key is a **ceiling**: its `access` and `scopes` are compared against the owning account's live
roles on every request and the weaker wins, so revoking a role narrows every key that account
holds. Revocation is immediate — the next request is `401`, with no token to expire.

---

## 6. Let the adapter do all of the above

Steps 1–4 are what `@monaca/node` implements. The point of the package is that you write the
configuration once and mount one handler; the flow cookie, the PKCE verifier, the state and nonce
checks, the id-token verification and the session cookie are not yours to get wrong.

```ts
// app/auth/[...all]/route.ts — Next.js
import { createMonacaAuth } from "@monaca/node";

const auth = createMonacaAuth({
  baseUrl: "https://auth.example.com",
  tenant: "demo",
  clientId: process.env.MONACA_CLIENT_ID!,
  redirectUri: "https://app.example.com/auth/callback",
  sessionSecret: process.env.MONACA_SESSION_SECRET!, // ≥ 32 bytes
});

export const GET = auth.handler;
export const POST = auth.handler;
```

That is the whole integration: `GET /auth/sign-in` starts the flow, `/auth/callback` finishes it and
sets a sealed `HttpOnly` session cookie. Sign-out is a same-origin `POST /auth/sign-out` so a link
on another site cannot clear the user's session; render it as a form:

```html
<form method="post" action="/auth/sign-out"><button>Sign out</button></form>
```

Hono is the same shape:

```ts
import { Hono } from "hono";
import { createMonacaAuth } from "@monaca/node";

const auth = createMonacaAuth({ /* as above */ });
const app = new Hono();

// `ownsPath` keeps the adapter out of every other route.
app.all("/auth/*", (c) => (auth.ownsPath(new URL(c.req.url)) ? auth.handler(c.req.raw) : c.notFound()));
```

Reading the session in a handler, and refusing without one:

```ts
const session = await auth.requireSession(request);
if (session instanceof Response) return session; // a 401 problem+json, already shaped
console.log(session.sub, session.claims.email);
```

`requireSession` returns the `Response` instead of throwing it, because a thrown value is invisible
to the type checker — a caller that forgot to handle it would still compile.

### What the adapter refuses, and why it matters

| Situation | Answer | Reason |
|---|---|---|
| `state` does not match the flow cookie | `400 state_mismatch` | A mismatch is a forged or stale callback. The detail never echoes either value. |
| No flow cookie (another browser, blocked cookie) | `400 callback_incomplete` | PKCE cannot be completed, and pretending otherwise would accept a code with no verifier. |
| Token endpoint returns `5xx` | `401 token_exchange_failed` | No session is created from a failed exchange. |
| `alg: none`, a wrong key, a wrong `iss`/`aud`, an expired token | `401 invalid_id_token` | The algorithm is pinned to ES256; without pinning a token could name its own algorithm. |
| `nonce` from a different sign-in | `401 invalid_id_token` | Otherwise a token minted for another flow would authenticate this one. |
| Provider is unreachable | `502 provider_unreachable` | This application is fine; the identity provider is not. That distinction tells on-call where to look. |

The session cookie is AES-GCM sealed, not merely signed: a signed-but-readable cookie would put the
access token in devtools, and `HttpOnly` does not prevent that — it only prevents scripts. Two
purpose-bound keys are derived from `sessionSecret`, so a flow cookie cannot be replayed as a session
cookie.

## Where to go next

- [`docs/contracts/m0.md`](../contracts/m0.md) — the binding contract, including every error code.
- [`docs/architecture.md`](../architecture.md) — how the pieces fit and why.
- `spec/openapi.json` — the generated document the SDK is built from.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `400` at authorize | `redirect_uri` does not exactly match a registered one. |
| `401` at the token endpoint | The verifier does not hash to the challenge, or the code was already used. |
| `403 MONACA_INSUFFICIENT_SCOPE` | The requested scope is not granted by the account's roles. |
| `401` with an API key | The key is revoked or expired, or `X-Monaca-Tenant` is needed on a multi-tenant deployment. |
