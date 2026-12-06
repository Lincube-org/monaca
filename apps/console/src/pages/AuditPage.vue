<script setup lang="ts">
import {
  AuditTimeline,
  Badge,
  Button,
  Card,
  CardContent,
  Input,
  Label,
  M0_ACTIONS,
  NativeSelect,
  truncateHash,
  toast,
} from "@monaca/ui";
import { Download, Fingerprint, RefreshCw, ShieldCheck } from "lucide-vue-next";
import { computed, ref, watch } from "vue";

import { api } from "@/api";
import { describeError } from "@/api/contract";
import type { AuditEvent, ListTenantAuditQuery } from "@/api/types";
import PageHeader from "@/components/PageHeader.vue";
import { chainHeadFingerprint } from "@/lib/chain-head";
import { useActionLabels } from "@/lib/action-labels";
import QueryBoundary from "@/components/QueryBoundary.vue";
import { t } from "@/i18n";
import {
  EMPTY_TENANT_AUDIT_FILTERS,
  buildTenantAuditQuery,
  canReadManagement,
  canWriteManagement,
  hasActiveTenantFilters,
  type AuditScope,
  type TenantAuditFilterDraft,
} from "@/lib/audit-filters";
import {
  useAudit,
  useGrants,
  useSession,
  useTenantAudit,
  useVerifyAudit,
  useVerifyTenantAudit,
} from "@/queries";
import { useUiStore } from "@/stores/ui";

/**
 * Audit.
 *
 * Two scopes share one append-only timeline presentation:
 * - `org` reads `GET /v1/orgs/{org}/audit` and exposes `GET /v1/orgs/{org}/audit/verify`.
 * - `tenant` reads `GET /v1/audit` with `action`, `action_prefix`, `actor`, `subject`, `from`, `to`
 *   filters, `total` count, and `head` sequence/hash telemetry.
 *
 * Both are strictly read-only (`management:read` or higher); reading never appends an audit event.
 */
const PAGE_SIZE = 50;

const ui = useUiStore();
const org = computed(() => ui.org);
const tenant = computed(() => ui.tenant);

const session = useSession();
const managementTier = computed(() => session.data.value?.management ?? "none");
const canRead = computed(() => canReadManagement(managementTier.value));
const canWrite = computed(() => canWriteManagement(managementTier.value));

const scope = ref<AuditScope>("org");
const action = ref("");

// The codes as sentences; shared with the overview so both read the same way.
const actionLabels = useActionLabels();

/**
 * The timeline's own chrome — its chain column, its verify verdict, its payload toggle.
 *
 * The component ships English defaults so it stays language-free for any consumer; a page that
 * speaks Chinese has to hand it a dictionary, and this is that page.
 */
const timelineLabels = {
  empty: t("audit.timeline.empty"),
  emptyHint: t("audit.timeline.emptyHint"),
  verified: t("audit.timeline.verified"),
  unverified: t("audit.timeline.unverified"),
  broken: t("audit.timeline.broken"),
  brokenAt: t("audit.timeline.brokenAt"),
  checked: t("audit.timeline.checked"),
  head: t("audit.timeline.head"),
  linkOk: t("audit.timeline.linkOk"),
  linkGap: t("audit.timeline.linkGap"),
  unknownAction: t("audit.timeline.unknownAction"),
  details: t("audit.timeline.details"),
  chainLabel: t("audit.timeline.chainLabel"),
  chainPrev: t("audit.timeline.chainPrev"),
  chainThis: t("audit.timeline.chainThis"),
};

const tenantDraft = ref<TenantAuditFilterDraft>({ ...EMPTY_TENANT_AUDIT_FILTERS });
const appliedTenantQuery = ref<ListTenantAuditQuery>({ limit: PAGE_SIZE });
const filterError = ref<string | null>(null);

const orgFirstPage = useAudit(
  org,
  computed(() => ({ action: action.value || undefined, limit: PAGE_SIZE })),
  computed(() => scope.value === "org" && canRead.value),
);
const tenantFirstPage = useTenantAudit(
  appliedTenantQuery,
  computed(() => scope.value === "tenant" && canRead.value),
);
const grants = useGrants(org);
const verify = useVerifyAudit(org);
const verifyTenant = useVerifyTenantAudit();
const verifying = computed(() => verify.isPending.value || verifyTenant.isPending.value);

const activeFirstPage = computed(() => (scope.value === "org" ? orgFirstPage : tenantFirstPage));

/** Older pages, oldest last. Cleared whenever the scope, org, or filter changes. */
const older = ref<AuditEvent[]>([]);
const olderCursor = ref<number | null>(null);
const loadingOlder = ref(false);

function resetOlder(): void {
  older.value = [];
  olderCursor.value = null;
}

watch([scope, org, action, appliedTenantQuery], () => {
  resetOlder();
});

const events = computed(() => {
  const first = activeFirstPage.value.data.value?.items ?? [];
  const seen = new Set(first.map((event) => event.id));
  return [...first, ...older.value.filter((event) => !seen.has(event.id))];
});

/** The cursor for the next fetch: the first page's `next`, or the last older page's. */
const nextCursor = computed(() => {
  if (older.value.length === 0) return activeFirstPage.value.data.value?.next ?? null;
  return olderCursor.value;
});

const hasMore = computed(() => nextCursor.value !== null && events.value.length > 0);

const isFiltered = computed(() =>
  scope.value === "org" ? action.value !== "" : hasActiveTenantFilters(appliedTenantQuery.value),
);

/** The head of the chain currently on screen — what a reader can anchor elsewhere. */
const currentHead = computed(() => activeFirstPage.value.data.value?.head);

async function copyHead(): Promise<void> {
  const head = currentHead.value;
  if (!head) return;
  const fingerprint = chainHeadFingerprint(
    scope.value === "org" ? org.value : tenant.value,
    head.seq,
    head.hash,
  );
  try {
    await navigator.clipboard.writeText(fingerprint);
    toast({
      title: t("audit.headCopied"),
      description: t("audit.headCopiedDescription", { fingerprint }),
    });
  } catch {
    // Clipboard access can be denied; show the value so it can still be copied by hand.
    toast({ title: t("audit.headCopyFailed"), description: fingerprint, variant: "error" });
  }
}

const headerStats = computed(() => {
  const page = activeFirstPage.value.data.value;
  const stats = [t("audit.count", { count: events.value.length })];
  if (page) {
    stats.push(t("audit.totalCount", { count: page.total }));
    stats.push(
      t("audit.chainHead", {
        seq: page.head.seq,
        hash: truncateHash(page.head.hash),
      }),
    );
  }
  return stats;
});

function applyTenantFilters(): void {
  const result = buildTenantAuditQuery(tenantDraft.value, PAGE_SIZE);
  if (!result.ok) {
    filterError.value =
      result.error === "invalid_from"
        ? t("audit.invalidFrom")
        : result.error === "invalid_to"
          ? t("audit.invalidTo")
          : result.error === "inverted_window"
            ? t("audit.invertedWindow")
            : t("audit.filterTooLong");
    return;
  }
  filterError.value = null;
  appliedTenantQuery.value = result.query;
}

function clearTenantFilters(): void {
  tenantDraft.value = { ...EMPTY_TENANT_AUDIT_FILTERS };
  filterError.value = null;
  appliedTenantQuery.value = { limit: PAGE_SIZE };
}

async function loadOlder(): Promise<void> {
  const cursor = nextCursor.value;
  if (cursor === null || loadingOlder.value) return;

  loadingOlder.value = true;
  try {
    const page =
      scope.value === "org"
        ? await api.listAudit(org.value, {
            action: action.value || undefined,
            before: Number(cursor),
            limit: PAGE_SIZE,
          })
        : await api.listTenantAudit({
            ...appliedTenantQuery.value,
            before: Number(cursor),
            limit: PAGE_SIZE,
          });
    older.value = [...older.value, ...page.items];
    olderCursor.value = page.next === null ? null : Number(page.next);
  } catch (error) {
    toast({ title: t("error.loadFailed"), description: describeError(error).title, variant: "error" });
  } finally {
    loadingOlder.value = false;
  }
}

async function runVerify(): Promise<void> {
  try {
    // The tenant chain is a different chain with its own head; verifying the wrong one would report
    // a verdict about rows the reader is not looking at.
    const result =
      scope.value === "org" ? await verify.mutateAsync() : await verifyTenant.mutateAsync();
    toast({
      title: result.valid ? t("audit.verified") : t("audit.broken"),
      description: result.valid
        ? t("audit.verifiedDescription", { count: result.checked })
        : t("audit.brokenDescription", {
            seq: result.first_broken?.seq ?? 0,
            reason: result.first_broken?.reason ?? "unknown",
          }),
      variant: result.valid ? "success" : "error",
    });
  } catch {
    toast({ title: t("audit.verifyFailed"), variant: "error" });
  }
}

/**
 * Download the chain as NDJSON.
 *
 * The console's verdict is a convenience; verification is the reader's. Handing over the file is
 * what makes "anyone can re-verify the chain" a claim the product can actually support.
 */
async function runExport(): Promise<void> {
  try {
    const text =
      scope.value === "org" ? await api.exportAudit(org.value) : await api.exportTenantAudit();
    const lines = text.trim().split("\n").filter(Boolean).length;
    const url = URL.createObjectURL(new Blob([text], { type: "application/x-ndjson" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = `audit-${scope.value === "org" ? org.value : tenant.value}-${new Date().toISOString().slice(0, 10)}.ndjson`;
    link.click();
    URL.revokeObjectURL(url);
    toast({
      title: t("audit.exported"),
      description: t("audit.exportedDescription", { count: lines }),
    });
  } catch {
    toast({ title: t("audit.exportFailed"), variant: "error" });
  }
}

function refresh(): void {
  resetOlder();
  void activeFirstPage.value.refetch();
}
</script>

<template>
  <div class="flex flex-col gap-5">
    <PageHeader
      :title="t('audit.title')"
      :subtitle="scope === 'org' ? t('audit.subtitle', { org }) : t('audit.subtitleTenant', { tenant })"
      :stats="headerStats"
    >
      <template #actions>
        <Button variant="ghost" size="sm" :disabled="!canRead" @click="refresh">
          <RefreshCw :class="activeFirstPage.isFetching.value ? 'animate-spin' : ''" />
          {{ t('common.refresh') }}
        </Button>
        <Button variant="ghost" size="sm" :disabled="!canRead || !currentHead" @click="copyHead">
          <Fingerprint />
          {{ t('audit.copyHead') }}
        </Button>
        <Button variant="ghost" size="sm" :disabled="!canRead" @click="runExport">
          <Download />
          {{ t('audit.export') }}
        </Button>
        <Button
          variant="primary"
          size="sm"
          :disabled="!canRead || verifying"
          @click="runVerify"
        >
          <ShieldCheck />
          {{ verifying ? t('audit.verifying') : t('audit.verify') }}
        </Button>
      </template>
    </PageHeader>

    <Card v-if="!canRead">
      <CardContent class="pt-4 text-[13px] text-ink-muted">
        <Badge variant="muted">{{ t('tenant.noAccess') }}</Badge>
        <span class="ml-2">{{ t('tenant.readOnlyHint') }}</span>
      </CardContent>
    </Card>
    <Card v-else-if="!canWrite">
      <CardContent class="pt-4 text-[13px] text-ink-muted">
        <Badge variant="muted">{{ t('tenant.readOnly') }}</Badge>
        <span class="ml-2">{{ t('tenant.readOnlyHint') }}</span>
      </CardContent>
    </Card>

    <div class="flex flex-wrap items-center justify-between gap-3">
      <div class="flex items-center gap-1.5" role="group" :aria-label="t('audit.scope')">
        <Button :disabled="!canWrite"
          :variant="scope === 'org' ? 'secondary' : 'ghost'"
          size="xs"
          :aria-pressed="scope === 'org'"
          @click="scope = 'org'"
        >
          {{ t('audit.scopeOrg') }}
        </Button>
        <Button
          :variant="scope === 'tenant' ? 'secondary' : 'ghost'"
          size="xs"
          :aria-pressed="scope === 'tenant'"
          @click="scope = 'tenant'"
        >
          {{ t('audit.scopeTenant') }}
        </Button>
      </div>

    </div>

    <div v-if="scope === 'org'" class="flex flex-wrap items-center gap-2.5">
      <label class="sr-only" for="audit-action">{{ t('audit.filterAction') }}</label>
      <NativeSelect id="audit-action" class="w-60" :model-value="action" @update:model-value="action = $event">
        <option value="">{{ t('audit.filterAll') }}</option>
        <option v-for="known in M0_ACTIONS" :key="known" :value="known">{{ known }}</option>
      </NativeSelect>

      <span class="mono-data text-[11.5px] text-ink-faint">
        {{ (grants.data.value?.items ?? []).length }} {{ t('nav.grants').toLowerCase() }}
      </span>
    </div>

    <form
      v-else
      class="grid grid-cols-1 gap-3 rounded-lg border border-rule bg-surface p-3.5 sm:grid-cols-2 lg:grid-cols-3"
      @submit.prevent="applyTenantFilters"
    >
      <div class="flex flex-col gap-1">
        <Label for="tenant-audit-action">{{ t('audit.filterAction') }}</Label>
        <Input
          id="tenant-audit-action"
          v-model="tenantDraft.action"
          placeholder="account.suspended"
          spellcheck="false"
        />
      </div>

      <div class="flex flex-col gap-1">
        <Label for="tenant-audit-action-prefix">{{ t('audit.filterActionPrefix') }}</Label>
        <Input
          id="tenant-audit-action-prefix"
          v-model="tenantDraft.action_prefix"
          :placeholder="t('audit.filterActionPrefixPlaceholder')"
          spellcheck="false"
        />
      </div>

      <div class="flex flex-col gap-1">
        <Label for="tenant-audit-actor">{{ t('audit.filterActor') }}</Label>
        <Input
          id="tenant-audit-actor"
          v-model="tenantDraft.actor"
          :placeholder="t('audit.filterActorPlaceholder')"
          spellcheck="false"
        />
      </div>

      <div class="flex flex-col gap-1">
        <Label for="tenant-audit-subject">{{ t('audit.filterSubject') }}</Label>
        <Input
          id="tenant-audit-subject"
          v-model="tenantDraft.subject"
          :placeholder="t('audit.filterSubjectPlaceholder')"
          spellcheck="false"
        />
      </div>

      <div class="flex flex-col gap-1">
        <Label for="tenant-audit-from">{{ t('audit.filterFrom') }}</Label>
        <Input
          id="tenant-audit-from"
          v-model="tenantDraft.from"
          placeholder="2026-11-27T00:00:00Z"
          spellcheck="false"
        />
      </div>

      <div class="flex flex-col gap-1">
        <Label for="tenant-audit-to">{{ t('audit.filterTo') }}</Label>
        <Input
          id="tenant-audit-to"
          v-model="tenantDraft.to"
          placeholder="2026-11-28T00:00:00Z"
          spellcheck="false"
        />
      </div>

      <div class="flex flex-wrap items-center justify-between gap-2 sm:col-span-2 lg:col-span-3">
        <p v-if="filterError" class="text-[12.5px] text-deny">{{ filterError }}</p>
        <span v-else class="text-[12px] text-ink-faint" />
        <div class="flex items-center gap-2">
          <Button type="button" variant="ghost" size="sm" @click="clearTenantFilters">
            {{ t('audit.clearFilters') }}
          </Button>
          <Button type="submit" variant="primary" size="sm" :disabled="!canRead">
            {{ t('audit.applyFilters') }}
          </Button>
        </div>
      </div>
    </form>

    <QueryBoundary
      v-if="canRead"
      :loading="activeFirstPage.isPending.value"
      :error="activeFirstPage.error.value"
      :empty="events.length === 0"
      :empty-title="t('audit.empty')"
      :empty-hint="scope === 'org' ? t('audit.emptyHint') : t('audit.emptyTenantHint')"
      :on-retry="() => activeFirstPage.refetch()"
    >
      <AuditTimeline
        :action-labels="actionLabels"
        :labels="timelineLabels"
        :events="events"
        :integrity="scope === 'org' ? verify.data.value : undefined"
        :filtered="isFiltered"
      />

      <div v-if="hasMore" class="flex justify-center pt-4">
        <Button variant="secondary" size="sm" :disabled="loadingOlder" @click="loadOlder">
          {{ loadingOlder ? t('common.loading') : t('audit.loadMore') }}
        </Button>
      </div>
    </QueryBoundary>
  </div>
</template>
