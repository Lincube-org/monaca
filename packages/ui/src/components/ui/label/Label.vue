<script setup lang="ts">
import { computed, type HTMLAttributes } from "vue";

import { cn } from "../../../lib/cn";

/**
 * A native `<label>`.
 *
 * It used to wrap reka-ui's Label, which dropped the `for` attribute: 52 labels rendered, none of
 * them associated with their control, so a screen reader announced every field as unlabelled. A
 * plain `<label>` already focuses its control on click and is what `for`/attribute inheritance
 * expect, so the wrapper was buying association problems, not behaviour.
 */
const props = defineProps<{ class?: HTMLAttributes["class"]; for?: string }>();

const classes = computed(() =>
  cn(
    "flex items-center gap-1.5 text-[12px] font-medium text-ink-muted",
    "peer-disabled:cursor-not-allowed peer-disabled:opacity-60",
    props.class,
  ),
);
</script>

<template>
  <label :for="props.for" :class="classes"><slot /></label>
</template>
