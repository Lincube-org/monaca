<script setup lang="ts">
import {
  Alert,
  AlertDescription,
  AlertTitle,
  Badge,
  Button,
  Card,
  CardContent,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  NativeSelect,
  ScopeBadge,
  toast,
} from "@monaca/ui";
import { Plus, RefreshCw, Trash2 } from "lucide-vue-next";
import { computed, ref, watch } from "vue";
import { RouterLink } from "vue-router";

import { describeError } from "@/api/contract";
import type { Grant, OrgRole } from "@/api/types";
import DataView from "@/components/DataView.vue";
import type { DataColumn } from "@/components/data-view";
import PageHeader from "@/components/PageHeader.vue";
import QueryBoundary from "@/components/QueryBoundary.vue";
import { t } from "@/i18n";
import { canWriteManagement } from "@/lib/audit-filters";
import {
  defaultResourceIdentifier,
  resolveSelectedResource,
  syncScopesForResource,
  validateGrantSubmission,
} from "@/lib/grant-form";
import {
  useAgents,
  useCreateGrant,
  useGrants,
  useMembers,
  useResources,
  useRevokeGrant,
  useSession,
} from "@/queries";
import { useUiStore } from "@/stores/ui";

/**
 * Grants.
 *
 * One row per grant, with the two facts that decide everything read from the row itself: the scope
 * chips and the resource it is scoped to. A grant that is expired or revoked stays visible with a
 * status badge rather than disappearing — "why did this token fail" is answered by what is still on
 * screen, and a console that hides revoked grants makes that question unanswerable.
 *
 * Resource audiences and selectable scopes come dynamically from `GET /v1/resources` (`useResources`).
 * If zero API resources are registered, grant creation is blocked with a CTA to `/resources`.
 */
const ui = useUiStore();
const org = computed(() => ui.org);

const session = useSession();
const canWrite = computed(() => canWriteManagement(session.data.value?.management));

const grants = useGrants(org);
const agents = useAgents(org);
const members = useMembers(org);
const resources = useResources();
const createGrant = useCreateGrant(org);
const revokeGrant = useRevokeGrant(org);

type StatusFilter = "all" | "active" | "revoked" | "expired";
const statusFilter = ref<StatusFilter>("active");

const open = ref(false);
const agentId = ref("");
const accountId = ref("");
const resource = ref("");
const scopes = ref<string[]>([]);
const formError = ref<string | null>(null);

const revokeTarget = ref<Grant | null>(null);

function statusOf(grant: Grant): StatusFilter {
  if (grant.revoked_at !== null) return "revoked";
  if (grant.expires_at !== null && Date.parse(grant.expires_at) <= Date.now()) return "expired";
  return "active";
}

const statusLabel: Record<StatusFilter, string> = {
  all: t("grants.filterAll"),
  active: t("grants.statusActive"),
  revoked: t("grants.statusRevoked"),
  expired: t("grants.statusExpired"),
};

const rows = computed(() => {
  const items = grants.data.value?.items ?? [];
  return statusFilter.value === "all" ? items : items.filter((grant) => statusOf(grant) === statusFilter.value);
});

const counts = computed(() => {
  const items = grants.data.value?.items ?? [];
  return {
    all: items.length,
    active: items.filter((grant) => statusOf(grant) === "active").length,
    revoked: items.filter((grant) => statusOf(grant) === "revoked").length,
    expired: items.filter((grant) => statusOf(grant) === "expired").length,
  };
});

const agentOptions = computed(() => agents.data.value?.items ?? []);
const memberOptions = computed(() => members.data.value?.items ?? []);
const resourceOptions = computed(() => resources.data.value?.items ?? []);
const hasResources = computed(() => resourceOptions.value.length > 0);
const resourcesMissing = computed(
  () => !resources.isPending.value && !resources.error.value && !hasResources.value,
);
const selectedResource = computed(() =>
  resolveSelectedResource(resourceOptions.value, resource.value),
);
const availableScopes = computed(() => selectedResource.value?.scopes ?? []);

watch(selectedResource, (next) => {
  scopes.value = syncScopesForResource(next, scopes.value);
});

function openDialog(): void {
  if (!canWrite.value || !hasResources.value) return;
  agentId.value = agentOptions.value[0]?.id ?? "";
  accountId.value = memberOptions.value[0]?.account_id ?? "";
  const initialResourceId = defaultResourceIdentifier(resourceOptions.value);
  resource.value = initialResourceId;
  const initialResource = resolveSelectedResource(resourceOptions.value, initialResourceId);
  scopes.value = syncScopesForResource(initialResource, []);
  formError.value = null;
  open.value = true;
}

function toggleScope(scope: string): void {
  scopes.value = scopes.value.includes(scope)
    ? scopes.value.filter((value) => value !== scope)
    : [...scopes.value, scope];
}

async function submit(): Promise<void> {
  const validation = validateGrantSubmission({
    canWrite: canWrite.value,
    resources: resourceOptions.value,
    agentId: agentId.value,
    accountId: accountId.value,
    resourceIdentifier: resource.value,
    scopes: scopes.value,
  });
  if (!validation.ok) {
    formError.value =
      validation.reason === "read_only"
        ? t("tenant.readOnlyHint")
        : validation.reason === "no_resources"
          ? t("grants.noResourcesHint")
          : validation.reason === "missing_agent"
            ? t("grants.missingAgent")
            : validation.reason === "missing_account"
              ? t("grants.missingAccount")
              : validation.reason === "unknown_resource"
                ? t("grants.unknownResource")
                : t("grants.noScopes");
    return;
  }
  formError.value = null;

  try {
    await createGrant.mutateAsync({
      agent_id: agentId.value,
      account_id: accountId.value,
      scopes: validation.scopes,
      resource: validation.resource.identifier,
      expires_at: null,
    });
    toast({ title: t("grants.statusActive"), variant: "success", description: validation.scopes.join(" ") });
    open.value = false;
  } catch (error) {
    formError.value = describeError(error).title;
  }
}

async function confirmRevoke(): Promise<void> {
  if (!canWrite.value) return;
  const grant = revokeTarget.value;
  if (!grant) return;
  try {
    await revokeGrant.mutateAsync(grant.id);
    toast({ title: t("grants.revoked"), description: grant.id, variant: "success" });
    revokeTarget.value = null;
  } catch (error) {
    toast({ title: t("grants.revokeFailed"), description: describeError(error).title, variant: "error" });
  }
}

function agentName(id: string): string {
  return agentOptions.value.find((agent) => agent.id === id)?.name ?? id;
}

function memberEmail(id: string): string {
  return memberOptions.value.find((member) => member.account_id === id)?.email ?? id;
}

const roleOf = (id: string): OrgRole | undefined =>
  memberOptions.value.find((member) => member.account_id === id)?.role;
const columns: DataColumn[] = [
  { key: "agent", label: t("grants.agent"), primary: true },
  { key: "delegator", label: t("grants.delegator"), primary: false, cellClass: "text-ink-muted" },
  { key: "scopes", label: t("grants.scopes"), primary: false },
  { key: "resource", label: t("grants.resource"), primary: false, cellClass: "mono-data max-w-[24ch] truncate text-[11.5px] text-ink-muted" },
  { key: "status", label: t("grants.status"), primary: false },
  { key: "actions", label: "", cards: false },
];
</script>

<template>
  <div class="flex flex-col gap-5">
    <PageHeader
      :title="t('grants.title')"
      :subtitle="t('grants.subtitle')"
      :stats="[
        t('grants.count', { count: counts.all }),
        `${counts.active} ${statusLabel.active.toLowerCase()}`,
      ]"
    >
      <template #actions>
        <Button variant="ghost" size="sm" @click="grants.refetch()">
          <RefreshCw :class="grants.isFetching.value ? 'animate-spin' : ''" />
          {{ t('common.refresh') }}
        </Button>
        <Button variant="primary" size="sm" :disabled="!canWrite || !hasResources" @click="openDialog">
          <Plus />
          {{ t('grants.title') }}
        </Button>
      </template>
    </PageHeader>

    <Card v-if="!canWrite">
      <CardContent class="pt-4 text-[13px] text-ink-muted">
        <Badge variant="muted">{{ t("tenant.readOnly") }}</Badge>
        <span class="ml-2">{{ t("tenant.readOnlyHint") }}</span>
      </CardContent>
    </Card>

    <Alert v-if="resourcesMissing" variant="warn">
      <div class="flex w-full flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <AlertTitle>{{ t("grants.noResources") }}</AlertTitle>
          <AlertDescription>{{ t("grants.noResourcesHint") }}</AlertDescription>
        </div>
        <Button as-child variant="secondary" size="sm">
          <RouterLink :to="{ name: 'resources' }">
            {{ t("grants.registerResource") }}
          </RouterLink>
        </Button>
      </div>
    </Alert>

    <!-- Status as a segmented row, since there are exactly four states and no free-text need. -->
    <div class="flex flex-wrap items-center gap-1.5" role="group" :aria-label="t('grants.filterStatus')">
      <Button
        v-for="option in (['active', 'all', 'revoked', 'expired'] as StatusFilter[])"
        :key="option"
        :variant="statusFilter === option ? 'secondary' : 'ghost'"
        size="xs"
        :aria-pressed="statusFilter === option"
        @click="statusFilter = option"
      >
        {{ statusLabel[option] }}
        <span class="mono-data text-[11px] text-ink-faint">{{ counts[option] }}</span>
      </Button>
    </div>

    <QueryBoundary
      :loading="grants.isPending.value"
      :error="grants.error.value"
      :empty="rows.length === 0"
      :empty-title="counts.all === 0 ? t('grants.empty') : t('grants.filterStatus')"
      :empty-hint="counts.all === 0 ? t('grants.emptyHint') : undefined"
      :on-retry="() => grants.refetch()"
    >
      <DataView :columns="columns" :rows="rows" row-key="id" storage-key="grants">
        <template #cell-agent="{ row: grant }">
              <span class="font-medium text-ink">{{ agentName(grant.agent_id) }}</span>
              <span class="mono-data mt-0.5 block text-[11px] text-ink-faint">{{ grant.id }}</span>
        </template>
        <template #cell-delegator="{ row: grant }">
              {{ memberEmail(grant.account_id) }}
              <Badge v-if="roleOf(grant.account_id)" variant="muted" class="ml-1.5">
                {{ roleOf(grant.account_id) }}
              </Badge>
        </template>
        <template #cell-scopes="{ row: grant }">
              <div class="flex flex-wrap gap-1">
                <ScopeBadge v-for="scope in grant.scopes" :key="scope" :scope="scope" />
              </div>
        </template>
        <template #cell-resource="{ row: grant }">
              {{ grant.resource }}
        </template>
        <template #cell-status="{ row: grant }">
              <Badge
                :variant="
                  statusOf(grant) === 'active' ? 'allow' : statusOf(grant) === 'revoked' ? 'deny' : 'warn'
                "
              >
                {{ statusLabel[statusOf(grant)] }}
              </Badge>
        </template>
        <template #cell-actions="{ row: grant }">
<Button
                v-if="statusOf(grant) === 'active'"
                variant="ghost"
                size="icon-sm"
                :disabled="!canWrite"
                :aria-label="t('grants.revoke')"
                @click="revokeTarget = grant"
              >
                <Trash2 />
              </Button>
        </template>
        <template #card-actions="{ row: grant }">
<Button v-if="statusOf(grant) === 'active'" variant="ghost" size="icon-sm" :disabled="!canWrite" :aria-label="t('grants.revoke')" @click="revokeTarget = grant" ><Trash2 /></Button>
        </template>
      </DataView>le>
    </QueryBoundary>

    <!-- Create. -->
    <Dialog v-model:open="open">
      <DialogContent class="max-w-[480px]">
        <DialogHeader>
          <DialogTitle>{{ t('grants.title') }}</DialogTitle>
          <DialogDescription>{{ t('grants.emptyHint') }}</DialogDescription>
        </DialogHeader>

        <div v-if="!hasResources" class="flex flex-col gap-3 py-2">
          <Alert variant="warn">
            <div>
              <AlertTitle>{{ t('grants.noResources') }}</AlertTitle>
              <AlertDescription>{{ t('grants.noResourcesHint') }}</AlertDescription>
            </div>
          </Alert>
          <DialogFooter>
            <Button variant="ghost" type="button" @click="open = false">{{ t('common.cancel') }}</Button>
            <Button as-child variant="primary">
              <RouterLink :to="{ name: 'resources' }" @click="open = false">
                {{ t('grants.registerResource') }}
              </RouterLink>
            </Button>
          </DialogFooter>
        </div>

        <form v-else class="flex flex-col gap-3.5" @submit.prevent="submit">
          <div class="flex flex-col gap-1.5">
            <label class="text-[12px] font-medium text-ink-muted" for="grant-agent">{{ t('grants.agent') }}</label>
            <NativeSelect id="grant-agent" v-model="agentId">
              <option v-for="agent in agentOptions" :key="agent.id" :value="agent.id">{{ agent.name }}</option>
            </NativeSelect>
          </div>

          <div class="flex flex-col gap-1.5">
            <label class="text-[12px] font-medium text-ink-muted" for="grant-account">
              {{ t('grants.delegator') }}
            </label>
            <NativeSelect id="grant-account" v-model="accountId">
              <option v-for="member in memberOptions" :key="member.account_id" :value="member.account_id">
                {{ member.email }}
              </option>
            </NativeSelect>
          </div>

          <div class="flex flex-col gap-1.5">
            <label class="text-[12px] font-medium text-ink-muted" for="grant-resource">
              {{ t('grants.resource') }}
            </label>
            <NativeSelect id="grant-resource" v-model="resource" :disabled="!hasResources">
              <option v-for="res in resourceOptions" :key="res.id" :value="res.identifier">
                {{ res.name }} ({{ res.identifier }})
              </option>
            </NativeSelect>
            <p class="text-[11.5px] text-ink-faint">{{ t('grants.resourceSelectHint') }}</p>
          </div>

          <fieldset class="flex flex-col gap-1.5 border-0 p-0">
            <legend class="mb-1.5 text-[12px] font-medium text-ink-muted">{{ t('grants.scopes') }}</legend>
            <div v-if="availableScopes.length > 0" class="flex flex-wrap gap-1.5">
              <button
                v-for="scope in availableScopes"
                :key="scope"
                type="button"
                :aria-pressed="scopes.includes(scope)"
                class="rounded-sm outline-offset-2"
                @click="toggleScope(scope)"
              >
                <ScopeBadge :scope="scope" :state="scopes.includes(scope) ? 'granted' : 'dropped'" />
              </button>
            </div>
            <p v-else class="text-[12px] text-ink-faint">
              {{ t('grants.noResourceScopes') }}
              <RouterLink :to="{ name: 'resources' }" class="ml-1 underline" @click="open = false">
                {{ t('grants.registerResource') }}
              </RouterLink>
            </p>
          </fieldset>

          <p v-if="formError" class="text-[12.5px] text-deny">{{ formError }}</p>

          <DialogFooter>
            <Button variant="ghost" type="button" @click="open = false">{{ t('common.cancel') }}</Button>
            <Button
              variant="primary"
              type="submit"
              :disabled="!canWrite || !hasResources || availableScopes.length === 0 || createGrant.isPending.value"
            >
              {{ createGrant.isPending.value ? t('common.saving') : t('common.yes') }}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>

    <!-- Revoke. -->
    <Dialog
      :open="revokeTarget !== null"
      @update:open="(value: boolean) => (value ? null : (revokeTarget = null))"
    >
      <DialogContent class="max-w-[420px]">
        <DialogHeader>
          <DialogTitle>{{ t('grants.revokeTitle') }}</DialogTitle>
          <DialogDescription>
            {{ t('grants.revokeDescription', { agent: revokeTarget ? agentName(revokeTarget.agent_id) : '' }) }}
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="ghost" @click="revokeTarget = null">{{ t('common.cancel') }}</Button>
          <Button variant="danger" :disabled="!canWrite || revokeGrant.isPending.value" @click="confirmRevoke">
            <Trash2 />
            {{ t('grants.revoke') }}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </div>
</template>
