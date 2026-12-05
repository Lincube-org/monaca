import { VueQueryPlugin, QueryClient } from "@tanstack/vue-query";
import { createPinia } from "pinia";
import { createApp } from "vue";

import App from "./App.vue";
import "./app.css";
import { USE_MOCKS } from "./api";
import { router } from "./router";

/**
 * Console entry point.
 *
 * Pinia holds UI state only (selected org, theme, sidebar); TanStack Query owns every server
 * response, so there is exactly one cache for server data and one for local preferences.
 */
const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      // A console is usually left open in a tab; refetching on every focus is what makes one feel
      // slow. Staleness is declared per query instead (see `src/queries.ts`).
      refetchOnWindowFocus: false,
      retry: (failureCount, error) => {
        // Never retry an auth failure: the answer will not change until the user signs in.
        const status = (error as { status?: number }).status;
        if (status === 401 || status === 403 || status === 404) return false;
        return failureCount < 2;
      },
    },
  },
});

/**
 * Refuse to render the console for a visitor the BFF has not authenticated.
 *
 * Without this the shell mounts for everyone and every query answers 401, which produces the worst
 * of both outcomes: a console that *looks* usable and silently does nothing. The BFF already knows
 * the answer (`/bff/session` is the same call the shell makes), so the shell asks once, before
 * mounting, and hands the visitor to the BFF's sign-in route.
 *
 * Three deliberate non-behaviours:
 *
 * * a failed request does not block the console — the BFF being unreachable is an outage the
 *   console cannot fix, and a blank page is a worse outage report than a console that says so;
 * * mock mode skips the check, because there is no BFF to ask;
 * * `replace` rather than `assign`, so an unauthenticated console never sits in the history as a
 *   page the user could go back to.
 */
async function requireSession(): Promise<void> {
  if (USE_MOCKS) return;
  let authenticated = true;
  try {
    const response = await fetch("/bff/session", {
      credentials: "same-origin",
      headers: { accept: "application/json" },
    });
    if (response.ok) {
      const body = (await response.json()) as { authenticated?: boolean };
      authenticated = body.authenticated !== false;
    }
  } catch {
    return;
  }
  if (!authenticated) window.location.replace("/bff/login");
}

void requireSession().then(() => {
  createApp(App).use(createPinia()).use(router).use(VueQueryPlugin, { queryClient }).mount("#app");
});
