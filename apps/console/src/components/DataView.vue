<script setup lang="ts" generic="T">
import { computed } from "vue";

import ViewToggle from "@/components/ViewToggle.vue";
import { useViewMode } from "@/composables/use-view-mode";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@monaca/ui";

import type { DataColumn } from "@/components/data-view";

/**
 * One list, two renderings.
 *
 * A table answers "how do these rows differ in *this* field", which needs columns side by side and
 * tolerates horizontal scrolling. Cards answer "what is in *this* row", which needs no scrolling at
 * all. Both are legitimate on both screen sizes — a phone user comparing expiries wants the table,
 * a desktop user skimming twenty clients wants the cards — so the switch is a preference rather than
 * a media query, and the preference is remembered per list.
 *
 * The page keeps ownership of the cell markup: each column renders through `#cell-<key>`, so badges,
 * secondary lines and links look exactly as they did in the hand-written table.
 */
const props = defineProps<{
  columns: DataColumn[];
  rows: T[];
  rowKey: string | ((row: T) => string);
  /** Distinct per list: the switch is remembered per list. */
  storageKey: string;
}>();

const mode = useViewMode(props.storageKey);
const cardColumns = computed(() => props.columns.filter((column) => column.cards !== false));

function keyOf(row: T): string {
  return typeof props.rowKey === "function"
    ? props.rowKey(row)
    : String((row as Record<string, unknown>)[props.rowKey]);
}
</script>

<template>
  <div class="flex flex-col gap-2">
    <div class="flex items-center justify-end">
      <ViewToggle v-model:mode="mode" />
    </div>

    <Table v-if="mode === 'table'">
      <TableHeader>
        <TableRow class="hover:bg-transparent">
          <TableHead
            v-for="column in columns"
            :key="column.key"
            :class="column.primary ? 'sticky left-0 z-10 bg-surface' : undefined"
          >
            {{ column.label }}
          </TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        <TableRow v-for="row in rows" :key="keyOf(row)">
          <TableCell
            v-for="column in columns"
            :key="column.key"
            :class="[column.cellClass, column.primary ? 'sticky left-0 z-10 bg-surface' : undefined]"
          >
            <slot :name="'cell-' + column.key" :row="row">
              {{ (row as Record<string, unknown>)[column.key] }}
            </slot>
          </TableCell>
        </TableRow>
      </TableBody>
    </Table>

    <div v-else class="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-3">
      <article
        v-for="row in rows"
        :key="keyOf(row)"
        class="flex flex-col gap-1.5 rounded-lg border border-rule bg-surface p-3"
      >
        <template v-for="(column, index) in cardColumns" :key="column.key">
          <p v-if="column.primary" class="text-[13.5px] font-medium text-ink">
            <slot :name="'cell-' + column.key" :row="row" />
          </p>
          <p v-else-if="index > 0" class="flex items-baseline gap-2 text-[12.5px] text-ink-muted">
            <span class="shrink-0 text-[11px] uppercase tracking-wide text-ink-faint">{{ column.label }}</span>
            <span class="min-w-0 truncate">
              <slot :name="'cell-' + column.key" :row="row" />
            </span>
          </p>
        </template>
        <div v-if="$slots['card-actions']" class="flex flex-wrap gap-1.5 pt-1">
          <slot name="card-actions" :row="row" />
        </div>
      </article>
    </div>
  </div>
</template>
