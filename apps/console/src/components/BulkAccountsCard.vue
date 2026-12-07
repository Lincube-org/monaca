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
  Label,
  Textarea,
  toast,
} from "@monaca/ui";
import { Download, Upload } from "lucide-vue-next";
import { computed, ref } from "vue";

import { describeError } from "@/api/contract";
import type { AccountImportResult } from "@/api/types";
import { t } from "@/i18n";
import { useCanWrite } from "@/composables/use-can-write";
import { useExportAccounts, useImportAccounts } from "@/queries";

/**
 * Bulk import and export (`/v1/accounts/import`, `/v1/accounts/export`).
 *
 * The import is a CSV whose columns are bound by name, and it is refused as a whole when a row is
 * ragged — a half-applied batch is worse than a rejected one, so the document has to be consistent
 * before anything is written.
 *
 * Two safeguards are visible rather than implied: **dry run is the default**, so the first thing an
 * administrator sees is what the file would do; and **the idempotency key is generated once per
 * dialog**, so pressing the button twice retries the same batch instead of creating a second one.
 */
const canWrite = useCanWrite();

const importAccounts = useImportAccounts();
const exportAccounts = useExportAccounts();

const open = ref(false);
const csv = ref("email,display_name\n");
const dryRun = ref(true);
const result = ref<AccountImportResult | null>(null);
const formError = ref<string | null>(null);
/** One key per batch: a retry after a network failure must be a replay, not a second import. */
const idempotencyKey = ref(crypto.randomUUID());

const summary = computed(() => {
  const value = result.value;
  if (!value) return "";
  if (value.dry_run) {
    return t("tenant.bulk.drySummary", {
      total: value.total,
      would: value.would_create,
      unchanged: value.unchanged,
    });
  }
  return t("tenant.bulk.applySummary", {
    total: value.total,
    created: value.created,
    unchanged: value.unchanged,
  });
});

function openForm(): void {
  csv.value = "email,display_name\n";
  dryRun.value = true;
  result.value = null;
  formError.value = null;
  idempotencyKey.value = crypto.randomUUID();
  open.value = true;
}

async function run(): Promise<void> {
  formError.value = null;
  result.value = null;
  try {
    result.value = await importAccounts.mutateAsync({
      csv: csv.value,
      dryRun: dryRun.value,
      idempotencyKey: idempotencyKey.value,
    });
    if (result.value.replayed) {
      toast({ title: t("tenant.bulk.replayed"), variant: "success" });
    }
  } catch (error) {
    formError.value = describeError(error).title;
  }
}

async function download(): Promise<void> {
  try {
    const rows = await exportAccounts.mutateAsync();
    const blob = new Blob([JSON.stringify({ accounts: rows }, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "accounts.json";
    anchor.click();
    URL.revokeObjectURL(url);
    toast({ title: t("tenant.bulk.exported", { count: rows.length }), variant: "success" });
  } catch (error) {
    toast({ title: t("tenant.bulk.failed"), description: describeError(error).title, variant: "error" });
  }
}
</script>

<template>
  <Card>
    <CardHeader class="flex-row items-center justify-between">
      <div>
        <CardTitle>{{ t("tenant.bulk.title") }}</CardTitle>
        <CardDescription>{{ t("tenant.bulk.subtitle") }}</CardDescription>
      </div>
      <div class="flex items-center gap-2">
        <Badge v-if="!canWrite" variant="muted">{{ t("tenant.readOnly") }}</Badge>
        <Button variant="ghost" size="sm" :disabled="exportAccounts.isPending.value" @click="download">
          <Download />
          {{ t("tenant.bulk.export") }}
        </Button>
        <Button v-if="canWrite" variant="secondary" size="sm" @click="openForm">
          <Upload />
          {{ t("tenant.bulk.import") }}
        </Button>
      </div>
    </CardHeader>
    <CardContent>
      <p class="m-0 text-[11.5px] leading-snug text-ink-faint">{{ t("tenant.bulk.columns", { columns: "email, display_name, username, locale, state" }) }}</p>
    </CardContent>
  </Card>

  <Dialog v-model:open="open">
    <DialogContent class="max-w-lg">
      <DialogHeader>
        <DialogTitle>{{ t("tenant.bulk.import") }}</DialogTitle>
        <DialogDescription>{{ t("tenant.bulk.importHint") }}</DialogDescription>
      </DialogHeader>

      <div class="flex max-h-[62vh] flex-col gap-3 overflow-y-auto pr-1">
        <div class="flex flex-col gap-1.5">
          <Label for="bulk-csv">{{ t("tenant.bulk.csv") }}</Label>
          <Textarea id="bulk-csv" v-model="csv" rows="7" spellcheck="false" class="mono-data" />
        </div>

        <label class="flex items-center gap-2 text-[12.5px] text-ink-muted">
          <Checkbox v-model="dryRun" />
          {{ t("tenant.bulk.dryRun") }}
        </label>

        <p v-if="formError" class="m-0 text-[12.5px] text-deny">{{ formError }}</p>

        <div v-if="result" class="flex flex-col gap-2 rounded border border-line-subtle p-2">
          <p class="m-0 text-[12.5px] font-medium text-ink">{{ summary }}</p>
          <div v-if="result.errors.length > 0" class="flex flex-col gap-1">
            <p v-for="row in result.errors" :key="row.row" class="m-0 text-[11.5px] text-deny">
              #{{ row.row }} · {{ row.message }}
            </p>
          </div>
          <p v-else class="m-0 text-[11.5px] text-ink-faint">
            {{ t("tenant.bulk.noErrors") }}
          </p>
        </div>

        <DialogFooter>
          <Button variant="ghost" type="button" @click="open = false">{{ t("tenant.domains.cancel") }}</Button>
          <Button variant="primary" type="button" :disabled="importAccounts.isPending.value" @click="run">
            {{ importAccounts.isPending.value ? t("tenant.bulk.running") : dryRun ? t("tenant.bulk.dryRunAction") : t("tenant.bulk.applyAction") }}
          </Button>
        </DialogFooter>
      </div>
    </DialogContent>
  </Dialog>
</template>
