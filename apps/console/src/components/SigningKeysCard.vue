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
  toast,
} from "@monaca/ui";
import { RotateCw } from "lucide-vue-next";
import { computed, ref } from "vue";

import { describeError } from "@/api/contract";
import type { SigningKey } from "@/api/types";
import QueryBoundary from "@/components/QueryBoundary.vue";
import { t, type MessageKey } from "@/i18n";
import { useCanWrite } from "@/composables/use-can-write";
import { useRetireSigningKey, useRotateSigningKey, useSigningKeys } from "@/queries";

/**
 * Token signing keys.
 *
 * The states are the feature: `active` signs, `overlap` still verifies (so a token minted a second
 * before the rotation keeps working until it expires, or until the window closes), and `retired`
 * verifies nothing. Rotation is therefore not a single irreversible act but a scheduled one, and the
 * card shows the window it lands in.
 *
 * Nothing here can be undone: rotating consumes the active key, and retiring ends a window early.
 * Both ask first.
 */
const canWrite = useCanWrite();

const keys = useSigningKeys();
const rotate = useRotateSigningKey();
const retire = useRetireSigningKey();

const rows = computed(() => keys.data.value?.items ?? []);

const confirmRotate = ref(false);
const confirmRetire = ref<SigningKey | null>(null);

const TONE: Record<SigningKey["state"], "allow" | "warn" | "muted"> = {
  active: "allow",
  retiring: "warn",
  retired: "muted",
};

const LABEL: Record<SigningKey["state"], MessageKey> = {
  active: "tenant.signingKeys.stateActive",
  retiring: "tenant.signingKeys.stateOverlap",
  retired: "tenant.signingKeys.stateRetired",
};

function short(kid: string): string {
  return kid.length <= 14 ? kid : kid.slice(0, 8) + "…" + kid.slice(-4);
}

function day(value: string | null): string {
  return value ? value.slice(0, 10) : "—";
}

async function doRotate(): Promise<void> {
  try {
    await rotate.mutateAsync(undefined);
    confirmRotate.value = false;
    toast({ title: t("tenant.signingKeys.rotated"), description: t("tenant.signingKeys.rotatedHint"), variant: "success" });
  } catch (error) {
    toast({ title: t("tenant.signingKeys.failed"), description: describeError(error).title, variant: "error" });
  }
}

async function doRetire(): Promise<void> {
  const row = confirmRetire.value;
  if (!row) return;
  try {
    await retire.mutateAsync(row.kid);
    confirmRetire.value = null;
    toast({ title: t("tenant.signingKeys.retiredDone"), variant: "success" });
  } catch (error) {
    toast({ title: t("tenant.signingKeys.failed"), description: describeError(error).title, variant: "error" });
  }
}
</script>

<template>
  <Card>
    <CardHeader class="flex-row items-center justify-between">
      <div>
        <CardTitle>{{ t("tenant.signingKeys.title") }}</CardTitle>
        <CardDescription>{{ t("tenant.signingKeys.subtitle") }}</CardDescription>
      </div>
      <div class="flex items-center gap-2">
        <Badge v-if="!canWrite" variant="muted">{{ t("tenant.readOnly") }}</Badge>
        <Button v-else variant="secondary" size="sm" :disabled="rotate.isPending.value" @click="confirmRotate = true">
          <RotateCw />
          {{ t("tenant.signingKeys.rotate") }}
        </Button>
      </div>
    </CardHeader>
    <CardContent>
      <QueryBoundary
        :loading="keys.isPending.value"
        :error="keys.error.value"
        :on-retry="() => keys.refetch()"
      >
        <ul class="m-0 flex list-none flex-col gap-3 p-0">
          <li v-for="row in rows" :key="row.id" class="flex items-start justify-between gap-3">
            <div class="min-w-0">
              <p class="m-0 flex flex-wrap items-center gap-2 text-[13px] font-medium text-ink">
                <span class="mono-data">{{ short(row.kid) }}</span>
                <Badge :variant="TONE[row.state]">{{ t(LABEL[row.state]) }}</Badge>
                <Badge variant="muted">{{ row.alg }}</Badge>
              </p>
              <p class="mono-data m-0 break-all text-[11.5px] text-ink-faint">
                {{ t("tenant.signingKeys.created", { when: day(row.created_at) }) }}
                <template v-if="row.overlap_until">
                  · {{ t("tenant.signingKeys.overlapUntil", { when: day(row.overlap_until) }) }}
                </template>
                <template v-if="row.retired_at">
                  · {{ t("tenant.signingKeys.retiredAt", { when: day(row.retired_at) }) }}
                </template>
              </p>
            </div>
            <Button
              v-if="canWrite && row.state === 'retiring'"
              variant="ghost"
              size="sm"
              class="shrink-0 text-ink-muted hover:text-deny"
              :disabled="retire.isPending.value"
              @click="confirmRetire = row"
            >
              {{ t("tenant.signingKeys.retire") }}
            </Button>
          </li>
        </ul>
      </QueryBoundary>

      <p class="m-0 mt-3 text-[11.5px] leading-snug text-ink-faint">{{ t("tenant.signingKeys.jwksHint") }}</p>
    </CardContent>
  </Card>

  <Dialog v-model:open="confirmRotate">
    <DialogContent class="max-w-md">
      <DialogHeader>
        <DialogTitle>{{ t("tenant.signingKeys.rotate") }}</DialogTitle>
        <DialogDescription>{{ t("tenant.signingKeys.rotateHint") }}</DialogDescription>
      </DialogHeader>
      <DialogFooter>
        <Button variant="ghost" type="button" @click="confirmRotate = false">{{ t("tenant.domains.cancel") }}</Button>
        <Button variant="primary" type="button" :disabled="rotate.isPending.value" @click="doRotate">
          {{ t("tenant.signingKeys.rotateConfirm") }}
        </Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>

  <Dialog :open="confirmRetire !== null" @update:open="(open) => { if (!open) confirmRetire = null; }">
    <DialogContent class="max-w-md">
      <DialogHeader>
        <DialogTitle>{{ t("tenant.signingKeys.retire") }}</DialogTitle>
        <DialogDescription>{{ t("tenant.signingKeys.retireHint") }}</DialogDescription>
      </DialogHeader>
      <DialogFooter>
        <Button variant="ghost" type="button" @click="confirmRetire = null">{{ t("tenant.domains.cancel") }}</Button>
        <Button variant="primary" type="button" :disabled="retire.isPending.value" @click="doRetire">
          {{ t("tenant.signingKeys.retireConfirm") }}
        </Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>
