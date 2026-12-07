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
  NativeSelect,
  toast,
} from "@monaca/ui";
import { Plus } from "lucide-vue-next";
import { computed, ref } from "vue";

import { describeError } from "@/api/contract";
import type { CustomFieldDefinition } from "@/api/types";
import QueryBoundary from "@/components/QueryBoundary.vue";
import { t } from "@/i18n";
import { useCanWrite } from "@/composables/use-can-write";
import { useCreateCustomField, useCustomFields, useDeleteCustomField } from "@/queries";

/**
 * Custom field definitions.
 *
 * A definition is schema, not data: it says which extra attributes an account carries, and those
 * values travel in the `monaca:attributes` claim. `kind` cannot be changed after creation, which is
 * why the dialog asks once and the list shows it as a badge rather than an editable control — the
 * same key holding a string one day and a number the next would reinterpret every stored value.
 */
const canWrite = useCanWrite();

const fields = useCustomFields();
const createField = useCreateCustomField();
const deleteField = useDeleteCustomField();

const rows = computed(() => fields.data.value?.items ?? []);

const open = ref(false);
const formError = ref<string | null>(null);
const key = ref("");
const kind = ref<"text" | "number" | "boolean">("text");
const description = ref("");
const required = ref(false);
const maxLength = ref<number | undefined>(undefined);

const keyLooksValid = computed(() => /^[a-z][a-z0-9_]{0,62}$/.test(key.value));

function openForm(): void {
  key.value = "";
  kind.value = "text";
  description.value = "";
  required.value = false;
  maxLength.value = undefined;
  formError.value = null;
  open.value = true;
}

async function submit(): Promise<void> {
  if (!keyLooksValid.value) {
    formError.value = t("tenant.customFields.invalidKey");
    return;
  }
  formError.value = null;
  try {
    await createField.mutateAsync({
      key: key.value,
      kind: kind.value,
      description: description.value.trim(),
      required: required.value,
      ...(kind.value === "text" && maxLength.value ? { max_length: maxLength.value } : {}),
    });
    open.value = false;
    toast({ title: t("tenant.customFields.added"), variant: "success" });
  } catch (error) {
    formError.value = describeError(error).title;
  }
}

async function remove(row: CustomFieldDefinition): Promise<void> {
  try {
    await deleteField.mutateAsync(row.key);
    toast({ title: t("tenant.customFields.removed", { key: row.key }), variant: "success" });
  } catch (error) {
    toast({ title: t("tenant.customFields.failed"), description: describeError(error).title, variant: "error" });
  }
}
</script>

<template>
  <Card>
    <CardHeader class="flex-row items-center justify-between">
      <div>
        <CardTitle>{{ t("tenant.customFields.title") }}</CardTitle>
        <CardDescription>{{ t("tenant.customFields.subtitle") }}</CardDescription>
      </div>
      <div class="flex items-center gap-2">
        <Badge v-if="!canWrite" variant="muted">{{ t("tenant.readOnly") }}</Badge>
        <Button v-else variant="secondary" size="sm" @click="openForm">
          <Plus />
          {{ t("tenant.customFields.add") }}
        </Button>
      </div>
    </CardHeader>
    <CardContent>
      <QueryBoundary
        :loading="fields.isPending.value"
        :error="fields.error.value"
        :on-retry="() => fields.refetch()"
      >
        <p v-if="rows.length === 0" class="m-0 text-[12.5px] text-ink-faint">{{ t("tenant.customFields.empty") }}</p>
        <ul v-else class="m-0 flex list-none flex-col gap-3 p-0">
          <li v-for="row in rows" :key="row.key" class="flex items-start justify-between gap-3">
            <div class="min-w-0">
              <p class="m-0 flex flex-wrap items-center gap-2 text-[13px] font-medium text-ink">
                <span class="mono-data">{{ row.key }}</span>
                <Badge variant="muted">{{ row.kind }}</Badge>
                <Badge v-if="row.required" variant="warn">{{ t("tenant.customFields.required") }}</Badge>
                <span v-if="row.max_length" class="text-[11px] text-ink-faint">
                  {{ t("tenant.customFields.maxLength", { n: row.max_length }) }}
                </span>
              </p>
              <p v-if="row.description" class="m-0 text-[11.5px] text-ink-faint">{{ row.description }}</p>
            </div>
            <Button
              v-if="canWrite"
              variant="ghost"
              size="sm"
              class="shrink-0 text-ink-muted hover:text-deny"
              :disabled="deleteField.isPending.value"
              @click="remove(row)"
            >
              {{ t("tenant.customFields.remove") }}
            </Button>
          </li>
        </ul>
      </QueryBoundary>

      <p class="m-0 mt-3 text-[11.5px] leading-snug text-ink-faint">{{ t("tenant.customFields.claimHint") }}</p>
    </CardContent>
  </Card>

  <Dialog v-model:open="open">
    <DialogContent class="max-w-md">
      <DialogHeader>
        <DialogTitle>{{ t("tenant.customFields.add") }}</DialogTitle>
        <DialogDescription>{{ t("tenant.customFields.addHint") }}</DialogDescription>
      </DialogHeader>

      <form class="flex flex-col gap-3.5" @submit.prevent="submit">
        <div class="flex flex-col gap-1.5">
          <Label for="field-key">{{ t("tenant.customFields.key") }}</Label>
          <Input id="field-key" v-model="key" placeholder="cost_center" autocomplete="off" spellcheck="false" />
          <p class="text-[11px] leading-snug text-ink-faint">{{ t("tenant.customFields.keyHint") }}</p>
        </div>
        <div class="flex flex-col gap-1.5">
          <Label for="field-kind">{{ t("tenant.customFields.kind") }}</Label>
          <NativeSelect id="field-kind" v-model="kind">
            <option value="text">text</option>
            <option value="number">number</option>
            <option value="boolean">boolean</option>
          </NativeSelect>
          <p class="text-[11px] leading-snug text-ink-faint">{{ t("tenant.customFields.kindHint") }}</p>
        </div>
        <div class="flex flex-col gap-1.5">
          <Label for="field-description">{{ t("tenant.customFields.description") }}</Label>
          <Input id="field-description" v-model="description" placeholder="Charged department" />
        </div>
        <div v-if="kind === 'text'" class="flex flex-col gap-1.5">
          <Label for="field-max">{{ t("tenant.customFields.maxLengthLabel") }}</Label>
          <Input id="field-max" v-model.number="maxLength" type="number" min="1" placeholder="32" />
        </div>
        <label class="flex items-center gap-2 text-[12.5px] text-ink-muted">
          <Checkbox v-model="required" />
          {{ t("tenant.customFields.requiredHint") }}
        </label>

        <p v-if="formError" class="m-0 text-[12.5px] text-deny">{{ formError }}</p>

        <DialogFooter>
          <Button variant="ghost" type="button" @click="open = false">{{ t("tenant.domains.cancel") }}</Button>
          <Button variant="primary" type="submit" :disabled="createField.isPending.value">
            {{ createField.isPending.value ? t("tenant.customFields.adding") : t("tenant.customFields.addAction") }}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>
</template>
