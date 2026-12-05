<script setup lang="ts">
import { LayoutGrid, Rows3 } from "lucide-vue-next";

import type { ViewMode } from "@/composables/use-view-mode";
import { t } from "@/i18n";

/**
 * The table/cards switch.
 *
 * Two icon buttons rather than a dropdown: this is flipped often enough (the same person reads a
 * list both ways depending on what they are hunting for) that one click must be enough, and the
 * current mode has to be visible without opening anything.
 */
defineProps<{ mode: ViewMode }>();
const emit = defineEmits<{ (event: "update:mode", value: ViewMode): void }>();
</script>

<template>
  <div
    class="inline-flex shrink-0 items-center gap-0.5 rounded-md border border-rule bg-surface p-0.5"
    role="group"
    :aria-label="t('view.label')"
  >
    <button
      type="button"
      class="grid size-7 place-items-center rounded-[5px] transition-colors"
      :class="mode === 'table' ? 'bg-surface-muted text-ink' : 'text-ink-faint hover:text-ink'"
      :aria-pressed="mode === 'table'"
      :title="t('view.table')"
      @click="emit('update:mode', 'table')"
    >
      <Rows3 class="size-4" aria-hidden="true" />
      <span class="sr-only">{{ t("view.table") }}</span>
    </button>
    <button
      type="button"
      class="grid size-7 place-items-center rounded-[5px] transition-colors"
      :class="mode === 'cards' ? 'bg-surface-muted text-ink' : 'text-ink-faint hover:text-ink'"
      :aria-pressed="mode === 'cards'"
      :title="t('view.cards')"
      @click="emit('update:mode', 'cards')"
    >
      <LayoutGrid class="size-4" aria-hidden="true" />
      <span class="sr-only">{{ t("view.cards") }}</span>
    </button>
  </div>
</template>
