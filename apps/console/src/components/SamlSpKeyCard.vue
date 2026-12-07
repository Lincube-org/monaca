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
  Label,
  Textarea,
  toast,
} from "@monaca/ui";
import { Copy, KeyRound } from "lucide-vue-next";
import { computed, ref } from "vue";

import { describeError } from "@/api/contract";
import QueryBoundary from "@/components/QueryBoundary.vue";
import { t } from "@/i18n";
import { useCanWrite } from "@/composables/use-can-write";
import { usePutSamlSpKey, useSamlSpKey } from "@/queries";

/**
 * The SP key pair (ADR 0012).
 *
 * Two audiences share one certificate: the IdP signs AuthnRequests against it, and an IdP that
 * encrypts assertions encrypts to it (ADR 0013). Both sides have to agree on the same bytes, so the
 * card shows the certificate verbatim with a copy button rather than a summary — the operator's next
 * step is to paste it somewhere else.
 *
 * The private half is never returned. Replacing the pair is a single operation because the server
 * retires the previous row first: there is exactly one live key, and the upload *is* the swap.
 */
const canWrite = useCanWrite();

const key = useSamlSpKey();
const put = usePutSamlSpKey();

const current = computed(() => key.data.value ?? null);

const open = ref(false);
const formError = ref<string | null>(null);
const privatePem = ref("");
const certPem = ref("");

const looksValid = computed(
  () => privatePem.value.includes("PRIVATE KEY") && certPem.value.includes("CERTIFICATE"),
);

function openForm(): void {
  privatePem.value = "";
  certPem.value = "";
  formError.value = null;
  open.value = true;
}

async function submit(): Promise<void> {
  if (!looksValid.value) {
    formError.value = t("tenant.spKey.invalid");
    return;
  }
  formError.value = null;
  try {
    await put.mutateAsync({
      private_key_pem: privatePem.value.trim(),
      cert_pem: certPem.value.trim(),
    });
    open.value = false;
    toast({ title: t("tenant.spKey.saved"), variant: "success" });
  } catch (error) {
    formError.value = describeError(error).title;
  }
}

async function copy(): Promise<void> {
  if (!current.value) return;
  try {
    await navigator.clipboard.writeText(current.value.cert_pem);
    toast({ title: t("tenant.spKey.copied"), variant: "success" });
  } catch {
    toast({ title: t("tenant.spKey.failed"), variant: "error" });
  }
}

function day(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toISOString().slice(0, 10);
}
</script>

<template>
  <Card>
    <CardHeader class="flex-row items-center justify-between">
      <div>
        <CardTitle>{{ t("tenant.spKey.title") }}</CardTitle>
        <CardDescription>{{ t("tenant.spKey.subtitle") }}</CardDescription>
      </div>
      <div class="flex items-center gap-2">
        <Badge v-if="!canWrite" variant="muted">{{ t("tenant.readOnly") }}</Badge>
        <Button v-else variant="secondary" size="sm" @click="openForm">
          <KeyRound />
          {{ current ? t("tenant.spKey.replace") : t("tenant.spKey.upload") }}
        </Button>
      </div>
    </CardHeader>
    <CardContent>
      <QueryBoundary
        :loading="key.isPending.value"
        :error="key.error.value"
        :on-retry="() => key.refetch()"
      >
        <p v-if="!current" class="m-0 text-[12.5px] text-ink-faint">{{ t("tenant.spKey.empty") }}</p>
        <div v-else class="flex flex-col gap-2">
          <p class="m-0 flex flex-wrap items-center gap-2 text-[13px] text-ink">
            <Badge variant="allow">{{ t("tenant.spKey.registered") }}</Badge>
            <span class="text-[11.5px] text-ink-faint">{{ t("tenant.spKey.since", { when: day(current.created_at) }) }}</span>
          </p>
          <pre class="mono-data m-0 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded border border-line-subtle p-2 text-[10.5px] text-ink-faint">{{ current.cert_pem }}</pre>
          <div>
            <Button variant="ghost" size="sm" @click="copy">
              <Copy />
              {{ t("tenant.spKey.copyCert") }}
            </Button>
          </div>
        </div>
      </QueryBoundary>

      <p class="m-0 mt-3 text-[11.5px] leading-snug text-ink-faint">{{ t("tenant.spKey.why") }}</p>
    </CardContent>
  </Card>

  <Dialog v-model:open="open">
    <DialogContent class="max-w-lg">
      <DialogHeader>
        <DialogTitle>{{ current ? t("tenant.spKey.replace") : t("tenant.spKey.upload") }}</DialogTitle>
        <DialogDescription>{{ t("tenant.spKey.formHint") }}</DialogDescription>
      </DialogHeader>

      <form class="flex max-h-[62vh] flex-col gap-3 overflow-y-auto pr-1" @submit.prevent="submit">
        <div class="flex flex-col gap-1.5">
          <Label for="sp-cert">{{ t("tenant.spKey.cert") }}</Label>
          <Textarea id="sp-cert" v-model="certPem" rows="5" spellcheck="false" class="mono-data" />
          <p class="text-[11px] leading-snug text-ink-faint">{{ t("tenant.spKey.certHint") }}</p>
        </div>
        <div class="flex flex-col gap-1.5">
          <Label for="sp-private">{{ t("tenant.spKey.private") }}</Label>
          <Textarea id="sp-private" v-model="privatePem" rows="5" spellcheck="false" class="mono-data" />
          <p class="text-[11px] leading-snug text-ink-faint">{{ t("tenant.spKey.privateHint") }}</p>
        </div>

        <p v-if="formError" class="m-0 text-[12.5px] text-deny">{{ formError }}</p>

        <DialogFooter>
          <Button variant="ghost" type="button" @click="open = false">{{ t("tenant.domains.cancel") }}</Button>
          <Button variant="primary" type="submit" :disabled="put.isPending.value">
            {{ put.isPending.value ? t("tenant.spKey.saving") : t("tenant.spKey.save") }}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>
</template>
