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
