/**
 * `@monaca/vue` — Vue 3 bindings for a browser sign-in.
 *
 * ```vue
 * <script setup lang="ts">
 * const auth = useMonacaAuth({ baseUrl, tenant, clientId, redirectUri });
 * </script>
 * <template>
 *   <button v-if="!auth.isAuthenticated.value" @click="auth.signIn()">Sign in</button>
 * </template>
 * ```
 *
 * The access token stays in memory; only the refresh token is persisted, in `sessionStorage`.
 */
export {
  BrowserAuthError,
  beginSignIn,
  browserEndpoints,
  clearAll,
  clearFlow,
  completeSignIn,
  isCallbackUrl,
  pendingReturnTo,
  resolveBrowserConfig,
  storedRefreshToken,
} from "./browser.ts";
export type { BrowserConfig, BrowserSession } from "./browser.ts";
export { createAuthGuard, useMonacaAuth } from "./composables.ts";
export type { RouterLike, UseMonacaAuth } from "./composables.ts";
