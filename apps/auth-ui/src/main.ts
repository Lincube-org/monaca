import { VueQueryPlugin, QueryClient } from "@tanstack/vue-query";
import { createApp, watch } from "vue";

import App from "./App.vue";
import "./app.css";
import { setMailLocale } from "./api/interaction";
import { locale } from "./i18n";
import { router } from "./router";

/**
 * Hosted sign-in entry point.
 *
 * There is no Pinia store here on purpose: the page has exactly one piece of state, it is scoped to
 * the interaction in the URL, and it should not survive a reload or leak between tenants. Query is
 * installed only so the interaction lookup gets its retry policy.
 */
const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      // A sign-in page is short-lived and its requests are cheap; refetching on focus would race
      // the redirect, so it is off.
      refetchOnWindowFocus: false,
      retry: false,
    },
  },
});

// Mail copy follows the page's language: the server falls back to the tenant default, so a request
// that names no locale is answered in the wrong language. One watcher beats threading it through
// every call site.
watch(locale, (value) => setMailLocale(value), { immediate: true });

createApp(App).use(router).use(VueQueryPlugin, { queryClient }).mount("#app");
