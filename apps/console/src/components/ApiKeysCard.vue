<script setup lang="ts">
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Input,
  Label,
  NativeSelect,
  toast,
} from "@monaca/ui";
import { Copy, Plus } from "lucide-vue-next";
import { computed, ref } from "vue";

import { describeError } from "@/api/contract";
import type { CreatedApiKey } from "@/api/types";
import QueryBoundary from "@/components/QueryBoundary.vue";
import { t } from "@/i18n";
import { useCanWrite } from "@/composables/use-can-write";
import { useApiKeys, useCreateApiKey, useRevokeApiKey } from "@/queries";

/**
 * Machine credentials (`/v1/api-keys`).
 *
 * A SCIM client, a deployment script or anything else that cannot sign a human in authenticates with
 * one of these. The secret exists in exactly one response — the creation — so the page shows it once
 * with a copy button and a sentence saying it cannot be recovered, rather than pretending a list
 * column could hold it.
 *
 * Access is a ceiling, not a promise: `read` refuses writes even when the scope would allow them.
 */
const canWrite = useCanWrite();

const keys = useApiKeys();
const createKey = useCreateApiKey();
const revokeKey = useRevokeApiKey();

const rows = computed(() => keys.data.value?.items ?? []);

const open = ref(false);
const formError = ref<string | null>(null);
const name = ref("");
const access = ref<"read" | "write" | "full">("read");
const scopes = ref("monaca:admin");
/** The one-time secret, held until the dialog closes and never refetched. */
const revealed = ref<CreatedApiKey | null>(null);

const scopesParsed = computed(() =>
  scopes.value
    .split(/[\s,]+/)
    .map((value) => value.trim())
    .filter((value) => value.length > 0),
);
const formLooksValid = computed(() => name.value.trim().length > 0 && scopesParsed.value.length > 0);

function openCreate(): void {
  name.value = "";
  access.value = "read";
  scopes.value = "monaca:admin";
  formError.value = null;
  revealed.value = null;
  open.value = true;
}

async function submit(): Promise<void> {
  if (!formLooksValid.value) {
    formError.value = t("tenant.apiKeys.invalid");
    return;
  }
  formError.value = null;
  try {
    revealed.value = await createKey.mutateAsync({
      name: name.value.trim(),
      scopes: scopesParsed.value,
      access: access.value,
    });
  } catch (error) {
    formError.value = describeError(error).title;
  }
}

async function copySecret(): Promise<void> {
  if (!revealed.value) return;
  try {
    await navigator.clipboard.writeText(revealed.value.key);
    toast({ title: t("tenant.apiKeys.copied"), variant: "success" });
  } catch {
    toast({ title: t("tenant.apiKeys.failed"), variant: "error" });
  }
}

async function revoke(row: { id: string; name: string }): Promise<void> {
  try {
    await revokeKey.mutateAsync(row.id);
    toast({ title: t("tenant.apiKeys.revoked", { name: row.name }), variant: "success" });
  } catch (error) {
    toast({ title: t("tenant.apiKeys.failed"), description: describeError(error).title, variant: "error" });
  }
}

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
      <div class="flex items-center gap-2">
        <Badge v-if="!canWrite" variant="muted">{{ t("tenant.readOnly") }}</Badge>
        <Button v-else variant="secondary" size="sm" @click="openCreate">
          <Plus />
          {{ t("tenant.apiKeys.create") }}
        </Button>
      </div>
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
            <Button
              v-if="canWrite && row.active"
              variant="ghost"
              size="sm"
              class="shrink-0 text-ink-muted hover:text-deny"
              :disabled="revokeKey.isPending.value"
              @click="revoke(row)"
            >
              {{ t("tenant.apiKeys.revoke") }}
            </Button>
          </li>
        </ul>
      </QueryBoundary>

      <p class="m-0 mt-3 text-[11.5px] leading-snug text-ink-faint">{{ t("tenant.apiKeys.scimHint") }}</p>
    </CardContent>
  </Card>

  <Dialog v-model:open="open">
    <DialogContent class="max-w-md">
      <DialogHeader>
        <DialogTitle>{{ revealed ? t("tenant.apiKeys.createdTitle") : t("tenant.apiKeys.create") }}</DialogTitle>
        <DialogDescription>
          {{ revealed ? t("tenant.apiKeys.oneTime") : t("tenant.apiKeys.createHint") }}
        </DialogDescription>
      </DialogHeader>

      <div v-if="revealed" class="flex flex-col gap-3">
        <div class="flex flex-col gap-1.5">
          <Label for="key-secret">{{ t("tenant.apiKeys.secret") }}</Label>
          <Input id="key-secret" :model-value="revealed.key" readonly class="mono-data" />
        </div>
        <DialogFooter>
          <Button variant="secondary" type="button" @click="copySecret">
            <Copy />
            {{ t("tenant.apiKeys.copy") }}
          </Button>
          <Button variant="primary" type="button" @click="open = false">{{ t("tenant.domains.cancel") }}</Button>
        </DialogFooter>
      </div>

      <form v-else class="flex flex-col gap-3.5" @submit.prevent="submit">
        <div class="flex flex-col gap-1.5">
          <Label for="key-name">{{ t("tenant.apiKeys.name") }}</Label>
          <Input id="key-name" v-model="name" placeholder="okta-scim" autocomplete="off" spellcheck="false" />
        </div>
        <div class="flex flex-col gap-1.5">
          <Label for="key-access">{{ t("tenant.apiKeys.access") }}</Label>
          <NativeSelect id="key-access" v-model="access">
            <option value="read">{{ t("tenant.apiKeys.accessRead") }}</option>
            <option value="write">{{ t("tenant.apiKeys.accessWrite") }}</option>
            <option value="full">{{ t("tenant.apiKeys.accessFull") }}</option>
          </NativeSelect>
        </div>
        <div class="flex flex-col gap-1.5">
          <Label for="key-scopes">{{ t("tenant.apiKeys.scopes") }}</Label>
          <Input id="key-scopes" v-model="scopes" spellcheck="false" />
          <p class="text-[11px] leading-snug text-ink-faint">{{ t("tenant.apiKeys.scopesHint") }}</p>
        </div>

        <p v-if="formError" class="m-0 text-[12.5px] text-deny">{{ formError }}</p>

        <DialogFooter>
          <Button variant="ghost" type="button" @click="open = false">{{ t("tenant.domains.cancel") }}</Button>
          <Button variant="primary" type="submit" :disabled="createKey.isPending.value">
            {{ createKey.isPending.value ? t("tenant.apiKeys.creating") : t("tenant.apiKeys.createAction") }}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>
</template>
