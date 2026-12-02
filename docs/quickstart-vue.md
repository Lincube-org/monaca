# Quickstart — Vue

A Vue 3 app that signs a user in with Monaca and reads their claims. This is the browser half of
[the Node quickstart](./quickstart-node.md); read that first if you have not created a client yet.

The one rule that shapes everything below: a **public** client keeps no secret, and a token that
reaches the browser is a token an attacker can read. So the code exchange runs in the browser with
PKCE, and the resulting access token is used for *this app's* API — never for the management API,
which requires `monaca:admin`.

---

## 1. Register a client with a browser redirect

```bash
curl -sS -X POST http://localhost:8080/v1/clients \
  -H "authorization: Bearer $MONACA_ADMIN_TOKEN" \
  -H "content-type: application/json" \
  -d '{
    "name": "my-spa",
    "kind": "public",
    "redirect_uris": ["http://localhost:5173/callback"],
    "scopes": ["openid", "profile", "email", "offline_access"]
  }'
```

`offline_access` is what earns a refresh token. Omit it if the app should re-authorize each visit.

## 2. Build the authorize URL

PKCE in the browser uses Web Crypto, which requires a secure context: `localhost` counts, a plain
HTTP host does not.

```ts
// src/auth.ts
const VERIFIER_KEY = "monaca.pkce.verifier";
const STATE_KEY = "monaca.pkce.state";

function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export async function beginSignIn(config: { baseUrl: string; clientId: string; redirectUri: string }) {
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  const challenge = base64url(new Uint8Array(digest));
  const state = base64url(crypto.getRandomValues(new Uint8Array(16)));

  // sessionStorage, not localStorage: the verifier must not outlive the tab.
  sessionStorage.setItem(VERIFIER_KEY, verifier);
  sessionStorage.setItem(STATE_KEY, state);

  const url = new URL(`${config.baseUrl}/t/demo/oauth2/authorize`);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", config.clientId);
  url.searchParams.set("redirect_uri", config.redirectUri);
  url.searchParams.set("scope", "openid profile email offline_access");
  url.searchParams.set("state", state);
  url.searchParams.set("code_challenge", challenge);
  url.searchParams.set("code_challenge_method", "S256");
  window.location.assign(url.toString());
}
```

## 3. Complete the callback

```ts
export async function completeSignIn(config: { baseUrl: string; clientId: string; redirectUri: string }) {
  const params = new URLSearchParams(window.location.search);
  const code = params.get("code");
  const returnedState = params.get("state");
  const expectedState = sessionStorage.getItem(STATE_KEY);
  const verifier = sessionStorage.getItem(VERIFIER_KEY);

  // A mismatched state means the response did not originate from this tab's request.
  if (!code || !verifier || returnedState !== expectedState) {
    throw new Error("sign-in response did not match the request");
  }
  sessionStorage.removeItem(STATE_KEY);
  sessionStorage.removeItem(VERIFIER_KEY);

  const response = await fetch(`${config.baseUrl}/t/demo/oauth2/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: config.redirectUri,
      client_id: config.clientId,
      code_verifier: verifier,
    }),
  });
  if (!response.ok) throw new Error(await response.text());

  const tokens = await response.json();
  const claims = JSON.parse(atob(tokens.id_token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
  return { tokens, claims };
}
```

> `atob` **decodes**; it does not verify. A browser app that must trust a claim for an
> authorization decision has to verify the signature against the tenant JWKS — or, better, let a
> backend make that decision and send the browser only what it may see.

## 4. A composable

```ts
// src/useSession.ts
import { ref } from "vue";
import { beginSignIn, completeSignIn } from "./auth.ts";

const config = {
  baseUrl: import.meta.env.VITE_MONACA_BASE_URL,
  clientId: import.meta.env.VITE_MONACA_CLIENT_ID,
  redirectUri: `${window.location.origin}/callback`,
};

const claims = ref<Record<string, unknown> | null>(null);
const accessToken = ref<string | null>(null);

export function useSession() {
  return {
    claims,
    accessToken,
    signIn: () => beginSignIn(config),
    async handleCallback() {
      const result = await completeSignIn(config);
      claims.value = result.claims;
      accessToken.value = result.tokens.access_token;
    },
    signOut() {
      claims.value = null;
      accessToken.value = null;
      const url = new URL(`${config.baseUrl}/t/demo/oauth2/end_session`);
      url.searchParams.set("client_id", config.clientId);
      url.searchParams.set("post_logout_redirect_uri", window.location.origin);
      window.location.assign(url.toString());
    },
  };
}
```

## 5. Guard a route

```ts
// src/router.ts
import { createRouter, createWebHistory } from "vue-router";
import { useSession } from "./useSession.ts";

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: "/", component: () => import("./pages/Home.vue") },
    { path: "/callback", component: () => import("./pages/Callback.vue") },
    { path: "/dashboard", component: () => import("./pages/Dashboard.vue"), meta: { needsAuth: true } },
  ],
});

router.beforeEach((to) => {
  const { claims, signIn } = useSession();
  if (to.meta.needsAuth && claims.value === null) {
    // Not an error: an unauthenticated visit is simply sent to sign in.
    void signIn();
    return false;
  }
  return true;
});

export default router;
```

A guard in the browser is a **usability** measure. The authority is the resource server: it must
reject a request whose token is absent, expired, or issued for a different audience, because a
route guard is trivially bypassed.

---

## Why the token stays out of localStorage

`localStorage` is readable by any script on the origin, so one XSS turns a stored token into a
stolen one. Keeping it in memory means a refresh signs the user in again — which is what the
refresh token is for, and the refresh token belongs on the server side of a BFF if you have one.

The console in this repository (`apps/console`) is the BFF pattern: the browser holds a session
cookie, and the Bun process holds the tokens. That is the shape to copy for an app that can run a
server.

## 6. Or use `@monaca/vue`

Sections 2–5 are what `@monaca/vue` implements. The package does the PKCE dance, verifies the id
token against the tenant JWKS, and exposes the result as reactive state:

```vue
<script setup lang="ts">
import { useMonacaAuth } from "@monaca/vue";

const auth = useMonacaAuth({
  baseUrl: "https://auth.example.com",
  tenant: "demo",
  clientId: import.meta.env.VITE_MONACA_CLIENT_ID,
  redirectUri: `${window.location.origin}/auth/callback`,
});
</script>

<template>
  <p v-if="auth.isAuthenticated.value">{{ auth.claims.value?.email }}</p>
  <button v-else @click="auth.signIn()">Sign in</button>
</template>
```

Finishing the callback, and guarding a route:

```ts
// the callback route
const destination = await auth.handleCallback(); // null when this is not a callback
if (destination !== null) router.replace(destination);

// the guard
import { createAuthGuard } from "@monaca/vue";
router.beforeEach(createAuthGuard(auth));
```

`handleCallback` strips `code` and `state` from the address bar with `replaceState`, so a reload
cannot replay a spent code and a copied URL does not carry one.

### What the package will not do

- It will not put the access token in `localStorage`. The token lives in a `shallowRef`; only the
  refresh token is persisted, in `sessionStorage`, which a closed tab destroys.
- It will not skip verification "because it is only the UI". The claims decide what the page shows,
  so an unverified token would let anyone display any identity — the browser verifies with the same
  library and the same pinned `ES256` as the server adapter.
- It will not consume the flow keys after an `await`. They are read and cleared before the exchange
  begins, so a double-invoked callback (StrictMode, a retry) cannot exchange the same code twice.

## Where to go next

- [Node quickstart](./quickstart-node.md) — the flow without a browser, plus the typed SDK.
- [`docs/contracts/m0.md`](../contracts/m0.md) — every endpoint and error code.
- [`docs/architecture.md`](../architecture.md) — the BFF and the gateway.
