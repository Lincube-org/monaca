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
import type { CreatedHook, Hook } from "@/api/types";
import QueryBoundary from "@/components/QueryBoundary.vue";
import { t } from "@/i18n";
import { useCanWrite } from "@/composables/use-can-write";
import { useCreateHook, useDeleteHook, useHooks, useUpdateHook } from "@/queries";

/**
 * Synchronous hooks — the five points where a flow stops and waits for somebody else's answer.
 *
 * The difference from a webhook is the whole reason this card exists: a webhook observes, a hook
 * decides. A `pre-sign-in` hook that answers "deny" refuses a password that is correct, and a
 * blocking hook that cannot answer decides by its failure policy. Both of those are shown on the row
 * because both are the reason an operator is looking at this page.
 *
 * The signing secret is revealed once, on creation, like every other secret in this console.
 */
const canWrite = useCanWrite();

const hooks = useHooks();
const createHook = useCreateHook();
const updateHook = useUpdateHook();
const deleteHook = useDeleteHook();

const rows = computed(() => hooks.data.value?.items ?? []);

const POINTS = ["pre-sign-in", "post-sign-in", "pre-sign-up", "post-sign-up", "pre-token"] as const;

const open = ref(false);
const formError = ref<string | null>(null);
const revealed = ref<CreatedHook | null>(null);
const point = ref<string>("pre-sign-in");
const url = ref("");
const timeout = ref(2000);
const failPolicy = ref<"fail_closed" | "fail_open">("fail_closed");

const urlLooksValid = computed(() => /^https?:\/\/[^\s]+$/.test(url.value.trim()));
const timeoutLooksValid = computed(() => timeout.value >= 50 && timeout.value <= 10_000);

function openForm(): void {
  point.value = "pre-sign-in";
  url.value = "";
  timeout.value = 2000;
  failPolicy.value = "fail_closed";
  formError.value = null;
  revealed.value = null;
  open.value = true;
}

async function submit(): Promise<void> {
  if (!urlLooksValid.value || !timeoutLooksValid.value) {
    formError.value = t("tenant.syncHooks.invalid");
    return;
  }
  formError.value = null;
  try {
    revealed.value = await createHook.mutateAsync({
      hook_point: point.value,
      url: url.value.trim(),
      timeout_ms: timeout.value,
      fail_policy: failPolicy.value,
    });
  } catch (error) {
    formError.value = describeError(error).title;
  }
}

async function toggle(row: Hook): Promise<void> {
  try {
    await updateHook.mutateAsync({ hook: row.id, body: { enabled: !row.enabled } });
    toast({ title: t("tenant.syncHooks.updated"), variant: "success" });
  } catch (error) {
    toast({ title: t("tenant.syncHooks.failed"), description: describeError(error).title, variant: "error" });
  }
}

async function remove(row: Hook): Promise<void> {
  try {
    await deleteHook.mutateAsync(row.id);
    toast({ title: t("tenant.syncHooks.removed"), variant: "success" });
  } catch (error) {
    toast({ title: t("tenant.syncHooks.failed"), description: describeError(error).title, variant: "error" });
  }
}

async function copySecret(): Promise<void> {
  if (!revealed.value) return;
  try {
    await navigator.clipboard.writeText(revealed.value.secret);
    toast({ title: t("tenant.syncHooks.copied"), variant: "success" });
  } catch {
    toast({ title: t("tenant.syncHooks.failed"), variant: "error" });
  }
}
</script>

<template>
  <Card>
    <CardHeader class="flex-row items-center justify-between">
      <div>
        <CardTitle>{{ t("tenant.syncHooks.title") }}</CardTitle>
        <CardDescription>{{ t("tenant.syncHooks.subtitle") }}</CardDescription>
      </div>
      <div class="flex items-center gap-2">
        <Badge v-if="!canWrite" variant="muted">{{ t("tenant.readOnly") }}</Badge>
        <Button v-else variant="secondary" size="sm" @click="openForm">
          <Plus />
          {{ t("tenant.syncHooks.add") }}
        </Button>
      </div>
    </CardHeader>
    <CardContent>
      <QueryBoundary
        :loading="hooks.isPending.value"
        :error="hooks.error.value"
        :on-retry="() => hooks.refetch()"
      >
        <p v-if="rows.length === 0" class="m-0 text-[12.5px] text-ink-faint">{{ t("tenant.syncHooks.empty") }}</p>
        <ul v-else class="m-0 flex list-none flex-col gap-4 p-0">
          <li v-for="row in rows" :key="row.id" class="flex items-start justify-between gap-3">
            <div class="min-w-0">
              <p class="m-0 flex flex-wrap items-center gap-2 text-[13px] font-medium text-ink">
                <span class="mono-data">{{ row.hook_point }}</span>
                <Badge :variant="row.enabled ? 'allow' : 'muted'">
                  {{ row.enabled ? t("tenant.syncHooks.enabled") : t("tenant.syncHooks.disabled") }}
                </Badge>
                <Badge :variant="row.fail_policy === 'fail_closed' ? 'deny' : 'warn'">
                  {{ row.fail_policy === "fail_closed" ? t("tenant.syncHooks.failClosed") : t("tenant.syncHooks.failOpen") }}
                </Badge>
              </p>
              <p class="mono-data m-0 break-all text-[11.5px] text-ink-faint">
                {{ row.url }} · {{ t("tenant.syncHooks.timeout", { ms: row.timeout_ms }) }}
              </p>
            </div>
            <div class="flex shrink-0 items-center gap-2">
              <Button v-if="canWrite" variant="ghost" size="sm" :disabled="updateHook.isPending.value" @click="toggle(row)">
                {{ row.enabled ? t("tenant.syncHooks.disable") : t("tenant.syncHooks.enable") }}
              </Button>
              <Button
                v-if="canWrite"
                variant="ghost"
                size="sm"
                class="text-ink-muted hover:text-deny"
                :disabled="deleteHook.isPending.value"
                @click="remove(row)"
              >
                {{ t("tenant.syncHooks.remove") }}
              </Button>
            </div>
          </li>
        </ul>
      </QueryBoundary>

      <p class="m-0 mt-3 text-[11.5px] leading-snug text-ink-faint">{{ t("tenant.syncHooks.whyHint") }}</p>
    </CardContent>
  </Card>

  <Dialog v-model:open="open">
    <DialogContent class="max-w-md">
      <DialogHeader>
        <DialogTitle>{{ revealed ? t("tenant.syncHooks.createdTitle") : t("tenant.syncHooks.add") }}</DialogTitle>
        <DialogDescription>
          {{ revealed ? t("tenant.syncHooks.secretHint") : t("tenant.syncHooks.addHint") }}
        </DialogDescription>
      </DialogHeader>

      <div v-if="revealed" class="flex flex-col gap-3">
        <div class="flex flex-col gap-1.5">
          <Label for="hook-secret">{{ t("tenant.syncHooks.secret") }}</Label>
          <Input id="hook-secret" :model-value="revealed.secret" readonly class="mono-data" />
        </div>
        <DialogFooter>
          <Button variant="secondary" type="button" @click="copySecret">
            <Copy />
            {{ t("tenant.syncHooks.copy") }}
          </Button>
          <Button variant="primary" type="button" @click="open = false">{{ t("tenant.domains.cancel") }}</Button>
        </DialogFooter>
      </div>

      <form v-else class="flex flex-col gap-3.5" @submit.prevent="submit">
        <div class="flex flex-col gap-1.5">
          <Label for="hook-point">{{ t("tenant.syncHooks.point") }}</Label>
          <NativeSelect id="hook-point" v-model="point">
            <option v-for="value in POINTS" :key="value" :value="value">{{ value }}</option>
          </NativeSelect>
          <p class="text-[11px] leading-snug text-ink-faint">{{ t("tenant.syncHooks.pointHint") }}</p>
        </div>
        <div class="flex flex-col gap-1.5">
          <Label for="hook-url">{{ t("tenant.syncHooks.url") }}</Label>
          <Input id="hook-url" v-model="url" placeholder="https://hooks.example.com/sign-in" spellcheck="false" />
        </div>
        <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div class="flex flex-col gap-1.5">
            <Label for="hook-timeout">{{ t("tenant.syncHooks.timeoutLabel") }}</Label>
            <Input id="hook-timeout" v-model.number="timeout" type="number" min="50" max="10000" step="50" />
          </div>
          <div class="flex flex-col gap-1.5">
            <Label for="hook-fail">{{ t("tenant.syncHooks.failPolicy") }}</Label>
            <NativeSelect id="hook-fail" v-model="failPolicy">
              <option value="fail_closed">{{ t("tenant.syncHooks.failClosed") }}</option>
              <option value="fail_open">{{ t("tenant.syncHooks.failOpen") }}</option>
            </NativeSelect>
          </div>
        </div>

        <p v-if="formError" class="m-0 text-[12.5px] text-deny">{{ formError }}</p>

        <DialogFooter>
          <Button variant="ghost" type="button" @click="open = false">{{ t("tenant.domains.cancel") }}</Button>
          <Button variant="primary" type="submit" :disabled="createHook.isPending.value">
            {{ createHook.isPending.value ? t("tenant.syncHooks.adding") : t("tenant.syncHooks.addAction") }}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>
</template>
