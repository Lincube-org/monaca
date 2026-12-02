import { computed, readonly, ref, shallowRef, type ComputedRef, type Ref } from "vue";
import {
  beginSignIn,
  clearAll,
  completeSignIn,
  isCallbackUrl,
  pendingReturnTo,
  type BrowserConfig,
  type BrowserSession,
} from "./browser.ts";

/** What {@link useMonacaAuth} returns. */
export interface UseMonacaAuth {
  /** The signed-in session, or `null`. */
  session: Readonly<Ref<BrowserSession | null>>;
  /** The verified claims, or `null`. */
  claims: ComputedRef<Record<string, unknown> | null>;
  /** True while a sign-in or refresh is in flight. */
  loading: Readonly<Ref<boolean>>;
  /** The last failure, or `null`. Cleared when a new attempt starts. */
  error: Readonly<Ref<Error | null>>;
  /** True when there is a session. */
  isAuthenticated: ComputedRef<boolean>;
  /** Redirect the browser to the provider. `returnTo` defaults to the current path. */
  signIn: (options?: { returnTo?: string }) => Promise<void>;
  /** Complete a callback if the current URL is one. Returns the destination path, or `null`. */
  handleCallback: () => Promise<string | null>;
  /** Clear the local session. The provider's own session is untouched. */
  signOut: (options?: { redirectTo?: string }) => void;
  /** True when the current URL is the registered redirect URI. */
  isCallback: ComputedRef<boolean>;
}

/**
 * A Vue composable around the browser OIDC flow.
 *
 * The access token is held in a `shallowRef` on purpose: a deep reactive proxy would hand out
 * writable references into the token and claims, and Vue's devtools would show them. `readonly`
 * closes the same hole from the template side.
 */
export function useMonacaAuth(config: BrowserConfig): UseMonacaAuth {
  const session = shallowRef<BrowserSession | null>(null);
  const loading = ref(false);
  const error = shallowRef<Error | null>(null);

  const claims = computed(() => session.value?.claims ?? null);
  const isAuthenticated = computed(() => session.value !== null);
  const isCallback = computed(() => isCallbackUrl(config));

  async function signIn(options: { returnTo?: string } = {}): Promise<void> {
    loading.value = true;
    error.value = null;
    try {
      const url = await beginSignIn(config, {
        returnTo: options.returnTo ?? defaultReturnTo(),
      });
      window.location.assign(url);
    } catch (err) {
      error.value = err instanceof Error ? err : new Error(String(err));
      loading.value = false;
      throw err;
    }
  }

  async function handleCallback(): Promise<string | null> {
    if (!isCallbackUrl(config)) return null;
    loading.value = true;
    error.value = null;
    try {
      const { session: next, returnTo } = await completeSignIn(config);
      session.value = next;
      // The code and state are removed from the address bar so a reload does not replay them and a
      // copied URL does not carry a spent code.
      window.history.replaceState({}, "", window.location.pathname);
      return returnTo;
    } catch (err) {
      error.value = err instanceof Error ? err : new Error(String(err));
      throw err;
    } finally {
      loading.value = false;
    }
  }

  function signOut(options: { redirectTo?: string } = {}): void {
    session.value = null;
    error.value = null;
    clearAll();
    const target = options.redirectTo;
    if (target !== undefined) window.location.assign(target);
  }

  return {
    session: readonly(session) as Readonly<Ref<BrowserSession | null>>,
    claims,
    loading: readonly(loading) as Readonly<Ref<boolean>>,
    error: readonly(error) as Readonly<Ref<Error | null>>,
    isAuthenticated,
    isCallback,
    signIn,
    handleCallback,
    signOut,
  };
}

/** Where to return after sign-in: the current path, minus the callback's own query string. */
function defaultReturnTo(): string {
  const path = `${window.location.pathname}${window.location.search}`;
  return path === "" ? "/" : path;
}

/** A Vue Router guard shape, without importing `vue-router`. */
export interface RouterLike {
  beforeEach: (guard: (to: { fullPath: string }) => unknown) => void;
}

/**
 * Redirect an unauthenticated visitor to sign-in, remembering where they were going.
 *
 * Written against a minimal structural type rather than `vue-router` itself so an app that uses
 * another router (or a hand-rolled one) can still use it — and so this package does not pull a
 * router into every consumer's bundle.
 *
 * `signIn` is expected to navigate. A guard cannot `await` a full-page redirect, so the guard
 * returns `false` to cancel the current navigation while the browser leaves for the provider.
 */
export function createAuthGuard(
  auth: Pick<UseMonacaAuth, "isAuthenticated" | "signIn">,
  options: { signInPath?: string } = {},
): (to: { fullPath: string }) => Promise<boolean | void> {
  const signInPath = options.signInPath ?? "/auth/sign-in";
  return async (to) => {
    if (auth.isAuthenticated.value) return true;
    // Already on the way to sign-in: let the navigation through rather than looping.
    if (to.fullPath.startsWith(signInPath)) return true;
    await auth.signIn({ returnTo: to.fullPath });
    return false;
  };
}

/** The path recorded when the flow began, for a callback component to consume. */
export { pendingReturnTo };
