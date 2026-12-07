<script setup lang="ts">
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Checkbox,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Input,
  Label,
  toast,
} from "@monaca/ui";
import { Plus } from "lucide-vue-next";
import { computed, ref } from "vue";

import { describeError } from "@/api/contract";
import type { WorkloadTrust } from "@/api/types";
import QueryBoundary from "@/components/QueryBoundary.vue";
import { t } from "@/i18n";
import { useCanWrite } from "@/composables/use-can-write";
import { useCreateWorkloadTrust, useDeleteWorkloadTrust, useWorkloadTrust } from "@/queries";

/**
 * Workload identity federation (ADR 0009).
 *
 * A CI job presents a token its platform minted; if that token's `iss` and `aud` match a row here,
 * it becomes the row's agent, carrying the row's grant. Nothing is fetched from the token's own
 * `jku` — the JWKS URI is pinned here, which is what keeps the token endpoint from becoming an SSRF
 * primitive.
 *
 * Revocation is the operation that matters: it is why this page exists, and why `DELETE` had to be
 * added to the API before the page could be honest.
 */
const canWrite = useCanWrite();

const trusts = useWorkloadTrust();
const createTrust = useCreateWorkloadTrust();
const deleteTrust = useDeleteWorkloadTrust();

const rows = computed(() => trusts.data.value?.items ?? []);

const open = ref(false);
const formError = ref<string | null>(null);
const issuer = ref("https://token.actions.githubusercontent.com");
const jwksUri = ref("https://token.actions.githubusercontent.com/.well-known/jwks");
const audience = ref("");
const agentId = ref("");
const grantId = ref("");
const enabled = ref(true);

const looksValid = computed(
  () =>
    /^https:\/\/[^\s]+$/.test(issuer.value.trim()) &&
    /^https:\/\/[^\s]+$/.test(jwksUri.value.trim()) &&
    audience.value.trim().length > 0 &&
    /^(agt|agr)_/.test(agentId.value.trim()) &&
    /^gr[nt]_/.test(grantId.value.trim()),
);

function openForm(): void {
  issuer.value = "https://token.actions.githubusercontent.com";
  jwksUri.value = "https://token.actions.githubusercontent.com/.well-known/jwks";
  audience.value = "";
  agentId.value = "";
  grantId.value = "";
  enabled.value = true;
  formError.value = null;
  open.value = true;
}

async function submit(): Promise<void> {
  if (!looksValid.value) {
    formError.value = t("tenant.workloadTrust.invalid");
    return;
  }
  formError.value = null;
  try {
    await createTrust.mutateAsync({
      issuer: issuer.value.trim(),
      jwks_uri: jwksUri.value.trim(),
      audience: audience.value.trim(),
      agent_id: agentId.value.trim(),
      grant_id: grantId.value.trim(),
      enabled: enabled.value,
    });
    open.value = false;
    toast({ title: t("tenant.workloadTrust.added"), variant: "success" });
  } catch (error) {
    formError.value = describeError(error).title;
  }
}

async function revoke(row: WorkloadTrust): Promise<void> {
  try {
    await deleteTrust.mutateAsync(row.id);
    toast({ title: t("tenant.workloadTrust.revoked"), variant: "success" });
  } catch (error) {
    toast({ title: t("tenant.workloadTrust.failed"), description: describeError(error).title, variant: "error" });
  }
}
</script>

<template>
  <Card>
    <CardHeader class="flex-row items-center justify-between">
      <div>
        <CardTitle>{{ t("tenant.workloadTrust.title") }}</CardTitle>
        <CardDescription>{{ t("tenant.workloadTrust.subtitle") }}</CardDescription>
      </div>
      <div class="flex items-center gap-2">
        <Badge v-if="!canWrite" variant="muted">{{ t("tenant.readOnly") }}</Badge>
        <Button v-else variant="secondary" size="sm" @click="openForm">
          <Plus />
          {{ t("tenant.workloadTrust.add") }}
        </Button>
      </div>
    </CardHeader>
    <CardContent>
      <QueryBoundary
        :loading="trusts.isPending.value"
        :error="trusts.error.value"
        :on-retry="() => trusts.refetch()"
      >
        <p v-if="rows.length === 0" class="m-0 text-[12.5px] text-ink-faint">{{ t("tenant.workloadTrust.empty") }}</p>
        <ul v-else class="m-0 flex list-none flex-col gap-3 p-0">
          <li v-for="row in rows" :key="row.id" class="flex items-start justify-between gap-3">
            <div class="min-w-0">
              <p class="m-0 flex flex-wrap items-center gap-2 text-[13px] font-medium text-ink">
                <span class="mono-data break-all">{{ row.issuer }}</span>
                <Badge :variant="row.enabled ? 'allow' : 'muted'">
                  {{ row.enabled ? t("tenant.workloadTrust.enabled") : t("tenant.workloadTrust.disabled") }}
                </Badge>
              </p>
              <p class="mono-data m-0 break-all text-[11.5px] text-ink-faint">
                aud {{ row.audience }} · {{ row.agent_id }} · {{ row.grant_id }}
              </p>
            </div>
            <Button
              v-if="canWrite"
              variant="ghost"
              size="sm"
              class="shrink-0 text-ink-muted hover:text-deny"
              :disabled="deleteTrust.isPending.value"
              @click="revoke(row)"
            >
              {{ t("tenant.workloadTrust.revoke") }}
            </Button>
          </li>
        </ul>
      </QueryBoundary>

      <p class="m-0 mt-3 text-[11.5px] leading-snug text-ink-faint">{{ t("tenant.workloadTrust.jwksHint") }}</p>
    </CardContent>
  </Card>

  <Dialog v-model:open="open">
    <DialogContent class="max-w-lg">
      <DialogHeader>
        <DialogTitle>{{ t("tenant.workloadTrust.add") }}</DialogTitle>
        <DialogDescription>{{ t("tenant.workloadTrust.addHint") }}</DialogDescription>
      </DialogHeader>

      <form class="flex max-h-[62vh] flex-col gap-3 overflow-y-auto pr-1" @submit.prevent="submit">
        <div class="flex flex-col gap-1.5">
          <Label for="wt-issuer">{{ t("tenant.workloadTrust.issuer") }}</Label>
          <Input id="wt-issuer" v-model="issuer" spellcheck="false" class="mono-data" />
          <p class="text-[11px] leading-snug text-ink-faint">{{ t("tenant.workloadTrust.issuerHint") }}</p>
        </div>
        <div class="flex flex-col gap-1.5">
          <Label for="wt-jwks">{{ t("tenant.workloadTrust.jwks") }}</Label>
          <Input id="wt-jwks" v-model="jwksUri" spellcheck="false" class="mono-data" />
        </div>
        <div class="flex flex-col gap-1.5">
          <Label for="wt-audience">{{ t("tenant.workloadTrust.audience") }}</Label>
          <Input id="wt-audience" v-model="audience" placeholder="monaca-demo" spellcheck="false" />
        </div>
        <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div class="flex flex-col gap-1.5">
            <Label for="wt-agent">{{ t("tenant.workloadTrust.agent") }}</Label>
            <Input id="wt-agent" v-model="agentId" placeholder="agt_…" spellcheck="false" class="mono-data" />
          </div>
          <div class="flex flex-col gap-1.5">
            <Label for="wt-grant">{{ t("tenant.workloadTrust.grant") }}</Label>
            <Input id="wt-grant" v-model="grantId" placeholder="grnt_…" spellcheck="false" class="mono-data" />
          </div>
        </div>
        <label class="flex items-center gap-2 text-[12.5px] text-ink-muted">
          <Checkbox v-model="enabled" />
          {{ t("tenant.workloadTrust.enabledHint") }}
        </label>

        <p v-if="formError" class="m-0 text-[12.5px] text-deny">{{ formError }}</p>

        <DialogFooter>
          <Button variant="ghost" type="button" @click="open = false">{{ t("tenant.domains.cancel") }}</Button>
          <Button variant="primary" type="submit" :disabled="createTrust.isPending.value">
            {{ createTrust.isPending.value ? t("tenant.workloadTrust.adding") : t("tenant.workloadTrust.addAction") }}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>
</template>
