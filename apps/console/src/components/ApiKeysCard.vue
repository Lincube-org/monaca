<script setup lang="ts">
import { Badge, Card, CardContent, CardDescription, CardHeader, CardTitle } from "@monaca/ui";
import { computed } from "vue";

import QueryBoundary from "@/components/QueryBoundary.vue";
import { t } from "@/i18n";
import { useApiKeys } from "@/queries";

/**
 * Machine credentials (`/v1/api-keys`) — read-only, and deliberately so.
 *
 * Creating, rotating or revoking a key requires *full* management access on the server, while a
 * browser session carries write: that is the guard that stops a partially-privileged session from
 * minting a credential with a broader scope than it holds. This card therefore lists what exists
 * (scopes, access ceiling, last use) and says who can change it, instead of offering buttons that
 * would answer 403.
 *
 * The list is still worth the surface: "which machine credentials exist and when was each last
 * used" is the question an operator asks when a SCIM client stops working.
 */
const keys = useApiKeys();
const rows = computed(() => keys.data.value?.items ?? []);

function when(value: string | number | null): string {
  if (value === null || value === "") return t("tenant.apiKeys.never");
  const date = typeof value === "number" ? new Date(value * 1000) : new Date(value);
  return Number.isNaN(date.getTime()) ? t("tenant.apiKeys.never") : date.toISOString().slice(0, 10);
}
</script>

<template>
  <Card>
    <CardHeader class="flex-row items-center justify-between">
      <div>
        <CardTitle>{{ t("tenant.apiKeys.title") }}</CardTitle>
        <CardDescription>{{ t("tenant.apiKeys.subtitle") }}</CardDescription>
      </div>
      <Badge variant="muted">{{ t("tenant.apiKeys.readOnly") }}</Badge>
    </CardHeader>
    <CardContent>
      <QueryBoundary
        :loading="keys.isPending.value"
        :error="keys.error.value"
        :on-retry="() => keys.refetch()"
      >
        <p v-if="rows.length === 0" class="m-0 text-[12.5px] text-ink-faint">
          {{ t("tenant.apiKeys.empty") }}
        </p>
        <ul v-else class="m-0 flex list-none flex-col gap-4 p-0">
          <li v-for="row in rows" :key="row.id" class="flex items-start justify-between gap-3">
            <div class="min-w-0">
              <p class="m-0 flex flex-wrap items-center gap-2 text-[13px] font-medium text-ink">
                {{ row.name }}
                <Badge :variant="row.active ? 'allow' : 'muted'">
                  {{ row.active ? t("tenant.apiKeys.active") : t("tenant.apiKeys.revokedBadge") }}
                </Badge>
                <Badge variant="muted">{{ row.access }}</Badge>
              </p>
              <p class="mono-data m-0 break-all text-[11.5px] text-ink-faint">
                {{ row.scopes.join(" ") }} · {{ t("tenant.apiKeys.created", { when: when(row.created_at) }) }}
                · {{ t("tenant.apiKeys.lastUsed", { when: when(row.last_used_at) }) }}
              </p>
            </div>
          </li>
        </ul>
      </QueryBoundary>

      <p class="m-0 mt-3 text-[11.5px] leading-snug text-ink-faint">{{ t("tenant.apiKeys.whereToChange") }}</p>
      <p class="m-0 mt-1 text-[11.5px] leading-snug text-ink-faint">{{ t("tenant.apiKeys.scimHint") }}</p>
    </CardContent>
  </Card>
</template>
