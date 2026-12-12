<script setup lang="ts">
import {
  Button,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  SidebarNav,
  SidebarNavItem,
  Toaster,
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@monaca/ui";
import { useQueryClient } from "@tanstack/vue-query";
import {
  AppWindow,
  Bot,
  Boxes,
  Building2,
  Check,
  ChevronsUpDown,
  Gauge,
  KeyRound,
  LayoutDashboard,
  LogIn,
  LogOut,
  Mail,
  Menu,
  Moon,
  Network,
  Plug,
  FileText,
  ScrollText,
  Send,
  Server,
  Settings,
  Shield,
  ShieldCheck,
  Sun,
  UserRound,
  Users,
  UsersRound,
  Webhook,
} from "lucide-vue-next";
import { computed, onMounted, ref, watch, type Component } from "vue";
import { Languages } from "lucide-vue-next";
import { RouterLink, RouterView, useRoute } from "vue-router";

import { USE_MOCKS } from "@/api";
import { useTheme } from "@/composables/use-theme";
import { locale, setLocale, t, type Locale } from "@/i18n";
import { useSession } from "@/queries";
import { useUiStore } from "@/stores/ui";

/**
 * The console shell.
 *
 * Layout concept: a fixed rail carrying identity (org switcher), navigation, and a persistent
 * footer of ground truth — who you are, whether the data is real, and the theme. Content is a
 * single full-bleed column. No card grid and no floating chrome: density is the point here, and a
 * border is only ever drawn where it encodes a boundary.
 *
 * The org switcher deliberately shows the tenant *above* the organization. A console that hides
 * which tenant you are editing is a console that lets you edit the wrong one, and in this product
 * cross-tenant mistakes are the expensive kind.
 */
const ui = useUiStore();
const route = useRoute();
const client = useQueryClient();
const { resolved, apply } = useTheme(() => ui.theme);
const session = useSession();

const email = computed(() => session.data.value?.email ?? t("common.unknown"));
const orgs = computed(() => session.data.value?.orgs ?? []);

/**
 * Signed in, but with no role that grants management access.
 *
 * Without this the console looks broken: every list answers 403 and the reader has no way to tell
 * "the system is down" from "you are not allowed". Saying which one it is costs one line.
 */
const lacksManagement = computed(() => session.data.value?.management === "none");

/** The language the switch would take you to, named in that language — never "zh-CN". */
const localeLabel = computed(() => (locale.value === "zh-CN" ? "English" : "简体中文"));

function toggleLocale(): void {
  const next: Locale = locale.value === "zh-CN" ? "en" : "zh-CN";
  setLocale(next);
}

const navItems: { name: string; label: string; icon: Component }[] = [
  { name: "overview", label: t("nav.overview"), icon: LayoutDashboard },
  { name: "organizations", label: t("nav.organizations"), icon: Building2 },
  { name: "applications", label: t("nav.applications"), icon: AppWindow },
  { name: "resources", label: t("nav.resources"), icon: Boxes },
  { name: "users", label: t("nav.users"), icon: UserRound },
  { name: "tenant-roles", label: t("nav.tenantRoles"), icon: Shield },
  { name: "members", label: t("nav.members"), icon: Users },
  { name: "groups", label: t("nav.groups"), icon: UsersRound },
  { name: "roles", label: t("nav.roles"), icon: ShieldCheck },
  { name: "sign-in-experience", label: t("nav.signInExperience"), icon: LogIn },
  { name: "rate-limits", label: t("nav.rateLimits"), icon: Gauge },
  { name: "email-templates", label: t("nav.emailTemplates"), icon: Mail },
  { name: "delivery", label: t("nav.delivery"), icon: Send },
  { name: "message-templates", label: t("nav.messageTemplates"), icon: FileText },
  { name: "connectors", label: t("nav.connectors"), icon: Plug },
  { name: "sso-connectors", label: t("nav.sso"), icon: Network },
  { name: "webhooks", label: t("nav.webhooks"), icon: Webhook },
  { name: "agents", label: t("nav.agents"), icon: Bot },
  { name: "mcp-servers", label: t("nav.mcpServers"), icon: Server },
  { name: "grants", label: t("nav.grants"), icon: KeyRound },
  { name: "audit", label: t("nav.audit"), icon: ScrollText },
  { name: "settings", label: t("nav.settings"), icon: Settings },
];

/** The route name drives the active marker, so a detail route keeps its section lit. */
const activeName = computed(() => String(route.name ?? ""));

/**
 * The four destinations a phone gets without opening anything.
 *
 * A bottom bar holding twenty items is a bottom bar nobody can hit: the thumb travel between the
 * first and the last is wider than the phone, and no label survives at that width. The bar carries
 * what a console is opened for, and the rest lives one tap away — in the same order the desktop rail
 * uses, so the memory of where things are still transfers.
 */
const mobileTabs = computed(() => navItems.slice(0, 4));
const mobileSheet = ref(false);

/** A destination was chosen, so the sheet has done its job. */
watch(() => route.name, () => { mobileSheet.value = false; });

function setTheme(choice: "system" | "light" | "dark"): void {
  ui.setTheme(choice);
  apply();
}

async function signOut(): Promise<void> {
  let next = "/bff/login";
  try {
    // The BFF answers with the identity provider's end-session URL. Destroying the gateway's session
    // alone would leave the SSO cookie intact, and the next sign-in would complete without asking
    // for a password — which is not what "sign out" means to the person clicking it.
    const response = await fetch("/bff/logout", { method: "POST", credentials: "same-origin" });
    if (response.ok) {
      const body = (await response.json()) as { logout_url?: string };
      if (body.logout_url) next = body.logout_url;
    }
  } catch {
    // A failed sign-out must not trap the user in a shell they explicitly asked to leave.
  }
  client.clear();
  window.location.href = next;
}

onMounted(apply);
</script>

<template>
  <TooltipProvider>
    <div class="flex h-full min-h-screen bg-paper text-ink">
      <aside
        class="sticky top-0 z-30 hidden h-screen shrink-0 flex-col border-r border-rule bg-surface transition-[width] duration-150 sm:flex"
        :class="ui.sidebarCollapsed ? 'w-[68px]' : 'w-[232px]'"
        :aria-label="t('nav.primary')"
      >
        <div class="flex h-14 items-center px-4">
          <RouterLink
            :to="{ name: 'overview' }"
            class="flex min-w-0 items-center gap-2 rounded-sm outline-offset-4"
            :aria-label="`${t('app.name')} ${t('app.console')}`"
          >
            <span
              class="grid size-6 shrink-0 place-items-center rounded-[5px] bg-brand text-[12px] font-semibold text-brand-on"
              aria-hidden="true"
            >
              m
            </span>
            <span v-if="!ui.sidebarCollapsed" class="truncate text-[13.5px] font-semibold tracking-[-0.01em]">
              {{ t("app.name") }}
            </span>
          </RouterLink>
        </div>

        <div class="px-2.5 pb-2">
          <DropdownMenu>
            <DropdownMenuTrigger as-child>
              <button
                type="button"
                class="flex w-full items-center gap-2 rounded-md border border-rule bg-surface px-2 py-1.5 text-left transition-colors hover:border-rule-strong hover:bg-surface-muted"
                :aria-label="t('org.switcherLabel')"
              >
                <Building2 class="size-3.5 shrink-0 text-ink-faint" aria-hidden="true" />
                <span v-if="!ui.sidebarCollapsed" class="min-w-0 flex-1">
                  <span class="block truncate text-[12.5px] font-medium leading-tight">{{ ui.org }}</span>
                  <span class="mono-data block truncate text-[10.5px] leading-tight text-ink-faint">
                    {{ ui.tenant }}
                  </span>
                </span>
                <ChevronsUpDown
                  v-if="!ui.sidebarCollapsed"
                  class="size-3.5 shrink-0 text-ink-faint"
                  aria-hidden="true"
                />
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start" class="min-w-56">
              <DropdownMenuLabel>
                {{ t("org.tenant") }}
                <span class="mono-data font-normal">{{ ui.tenant }}</span>
              </DropdownMenuLabel>
              <DropdownMenuLabel class="pt-0">{{ t("org.organization") }}</DropdownMenuLabel>
              <DropdownMenuItem
                v-for="entry in orgs"
                :key="entry.slug"
                @select="ui.setOrg(entry.slug)"
              >
                <Check class="size-3.5" :class="entry.slug === ui.org ? 'opacity-100' : 'opacity-0'" />
                <span class="flex-1 truncate">{{ entry.slug }}</span>
                <span class="mono-data text-[11px] text-ink-faint">{{ entry.role }}</span>
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem :disabled="true">
                <span class="text-[11.5px] leading-snug text-ink-faint">{{ t("org.switcherLabel") }}</span>
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>

        <div class="scroll-thin min-h-0 flex-1 overflow-y-auto px-2.5 pb-3">
          <SidebarNav :label="t('nav.primary')">
            <SidebarNavItem
              v-for="item in navItems"
              :key="item.name"
              as-child
              :active="activeName === item.name"
            >
              <RouterLink :to="{ name: item.name }" :title="ui.sidebarCollapsed ? item.label : undefined">
                <component :is="item.icon" />
                <span v-if="!ui.sidebarCollapsed" class="truncate">{{ item.label }}</span>
              </RouterLink>
            </SidebarNavItem>
          </SidebarNav>
        </div>

        <!-- Ground-truth strip: the rail's last job is to say what you are looking at. -->
        <div class="border-t border-rule p-2.5">
          <SidebarNav :label="t('session.signedInAs')">
            <SidebarNavItem as-child>
              <button type="button" class="w-full" :title="t('session.signOut')" @click="signOut">
                <LogOut />
                <span v-if="!ui.sidebarCollapsed" class="min-w-0 flex-1 truncate text-left">{{ email }}</span>
              </button>
            </SidebarNavItem>
            <!-- The account centre is a different origin; without this link a person has no way to
                 reach their own password, second factor or devices from the console. -->
            <SidebarNavItem v-if="session.data.value?.account_url" as-child>
              <a
                :href="session.data.value.account_url"
                class="w-full"
                :title="t('session.accountCentre')"
              >
                <UserRound />
                <span v-if="!ui.sidebarCollapsed" class="min-w-0 flex-1 truncate text-left">
                  {{ t("session.accountCentre") }}
                </span>
              </a>
            </SidebarNavItem>
          </SidebarNav>

          <p
            v-if="USE_MOCKS"
            class="mt-1.5 flex items-center gap-1.5 px-2 text-[11px] text-ink-faint"
            :title="t('session.mocksHint')"
          >
            <span class="size-1.5 shrink-0 rounded-full bg-warn" aria-hidden="true" />
            <span v-if="!ui.sidebarCollapsed" class="truncate">{{ t("session.mocks") }}</span>
          </p>

          <div class="mt-1.5 flex items-center gap-1">
            <!-- Language before theme: it changes every word on the page, so it is the first
                 control a new operator looks for when the console is in the wrong language. -->
            <Tooltip>
              <TooltipTrigger as-child>
                <Button variant="ghost" size="icon-sm" :aria-label="localeLabel" @click="toggleLocale">
                  <Languages />
                </Button>
              </TooltipTrigger>
              <TooltipContent>{{ localeLabel }}</TooltipContent>
            </Tooltip>
            <Tooltip>
              <TooltipTrigger as-child>
                <Button
                  variant="ghost"
                  size="icon-sm"
                  :aria-label="t('theme.toggle')"
                  @click="setTheme(resolved === 'dark' ? 'light' : 'dark')"
                >
                  <Sun v-if="resolved === 'dark'" />
                  <Moon v-else />
                </Button>
              </TooltipTrigger>
              <TooltipContent>{{ resolved === "dark" ? t("theme.light") : t("theme.dark") }}</TooltipContent>
            </Tooltip>
            <Tooltip>
              <TooltipTrigger as-child>
                <Button
                  variant="ghost"
                  size="icon-sm"
                  :aria-label="ui.sidebarCollapsed ? t('nav.expand') : t('nav.collapse')"
                  @click="ui.toggleSidebar()"
                >
                  <Menu />
                </Button>
              </TooltipTrigger>
              <TooltipContent>
                {{ ui.sidebarCollapsed ? t("nav.expand") : t("nav.collapse") }}
              </TooltipContent>
            </Tooltip>
          </div>
        </div>
      </aside>

      <div class="flex min-w-0 flex-1 flex-col">
        <!-- Compact top bar for narrow viewports, where the rail is hidden. -->
        <header
          class="sticky top-0 z-20 flex h-14 items-center gap-3 border-b border-rule bg-paper/85 px-4 backdrop-blur-sm sm:px-5"
        >
          <RouterLink
            :to="{ name: 'overview' }"
            class="flex min-w-0 items-center gap-2 sm:hidden"
            :aria-label="`${t('app.name')} ${t('app.console')}`"
          >
            <span
              class="grid size-6 shrink-0 place-items-center rounded-[5px] bg-brand text-[12px] font-semibold text-brand-on"
              aria-hidden="true"
            >
              m
            </span>
          </RouterLink>

          <span class="mono-data ml-auto hidden shrink-0 text-[11.5px] text-ink-faint sm:block">
            {{ ui.tenant }} / {{ ui.org }}
          </span>
        </header>

        <p
          v-if="lacksManagement"
          class="border-b border-warn/40 bg-warn-soft px-4 py-2 text-[12.5px] leading-snug text-ink sm:px-5"
          role="status"
        >
          {{ t("session.noManagement") }}
          <RouterLink :to="{ name: 'users' }" class="ml-1 underline underline-offset-2 hover:text-ink">
            {{ t("session.noManagementAction") }}
          </RouterLink>
        </p>

        <!-- The phone's bar needs room underneath, or the last card hides behind it. -->
        <main class="min-w-0 flex-1 px-4 py-5 pb-24 sm:px-5 sm:pb-5">
          <RouterView />
        </main>
      </div>

      <!-- The phone's navigation. The rail is hidden below `sm`, and a horizontal strip of
           twenty labels in the header was the previous answer to that — it is not navigation,
           it is a list you scroll until you find the word you want. A thumb reaches the bottom of
           a phone, so the four everyday destinations sit there and everything else is one tap
           away. -->
      <nav
        class="fixed inset-x-0 bottom-0 z-30 flex items-stretch border-t border-rule bg-surface pb-[env(safe-area-inset-bottom)] sm:hidden"
        :aria-label="t('nav.primary')"
      >
        <RouterLink
          v-for="item in mobileTabs"
          :key="item.name"
          :to="{ name: item.name }"
          class="flex flex-1 flex-col items-center gap-0.5 py-2 text-[10.5px] font-medium"
          :class="activeName === item.name ? 'text-brand' : 'text-ink-muted'"
        >
          <component :is="item.icon" class="size-[18px]" aria-hidden="true" />
          <span class="max-w-full truncate px-1">{{ item.label }}</span>
        </RouterLink>
        <button
          type="button"
          class="flex flex-1 flex-col items-center gap-0.5 py-2 text-[10.5px] font-medium"
          :class="mobileSheet ? 'text-brand' : 'text-ink-muted'"
          :aria-expanded="mobileSheet"
          @click="mobileSheet = !mobileSheet"
        >
          <Menu class="size-[18px]" aria-hidden="true" />
          <span class="max-w-full truncate px-1">{{ t("nav.more") }}</span>
        </button>
      </nav>

      <div
        v-if="mobileSheet"
        class="fixed inset-0 z-40 bg-ink/30 sm:hidden"
        role="presentation"
        @click.self="mobileSheet = false"
      >
        <nav
          class="absolute inset-x-0 bottom-0 max-h-[70vh] overflow-y-auto rounded-t-xl border-t border-rule bg-surface p-3 pb-[calc(env(safe-area-inset-bottom)+0.75rem)]"
          :aria-label="t('nav.more')"
        >
          <p class="px-2 pb-2 text-[11px] font-semibold uppercase tracking-wide text-ink-faint">
            {{ t("nav.more") }}
          </p>
          <RouterLink
            v-for="item in navItems"
            :key="item.name"
            :to="{ name: item.name }"
            class="flex items-center gap-3 rounded-md px-2 py-2 text-[13.5px]"
            :class="activeName === item.name ? 'bg-surface-muted text-ink' : 'text-ink-muted'"
          >
            <component :is="item.icon" class="size-4" aria-hidden="true" />
            <span class="truncate">{{ item.label }}</span>
          </RouterLink>
        </nav>
      </div>
    </div>

    <Toaster :region-label="t('app.console')" />
  </TooltipProvider>
</template>
