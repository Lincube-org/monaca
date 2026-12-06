import { ref, watch } from "vue";

export type ViewMode = "table" | "cards";

/**
 * Which way a list is drawn, remembered per list.
 *
 * The two views answer different questions and neither is a mobile fallback for the other: a table
 * is for comparing the same field across rows, cards are for reading one row without dragging the
 * page sideways. A phone needs the first as much as a desktop needs the second, so the choice is a
 * preference, not a breakpoint.
 *
 * The preference lives in `localStorage` under the list's own key: an operator who reads the audit
 * log as cards should not have to re-choose every visit, and choosing cards on accounts must not
 * change applications.
 */
const KEY_PREFIX = "monaca.console.view.";

/**
 * The layout a list starts in when the reader has not chosen one.
 *
 * Anything narrower than a laptop starts in cards: the table is still one tap away and scrolls
 * sideways, but a first view that is cut off at the right edge reads as broken rather than as
 * "there is more to the right". A desktop starts in the table, which is what it is good at.
 */
function defaultMode(): ViewMode {
  const browser = globalThis as { matchMedia?: (query: string) => { matches: boolean } };
  if (typeof browser.matchMedia !== "function") return "table";
  // 1024, not 640: a five-column table with a right-aligned action column needs the width. At 768 it
  // still renders, but only by scrolling sideways — the action buttons are off screen, which is the
  // same "looks cut off" problem the phone had, just later.
  return browser.matchMedia("(max-width: 1023px)").matches ? "cards" : "table";
}

export function useViewMode(storageKey: string, fallback?: ViewMode) {
  const key = KEY_PREFIX + storageKey;
  const stored = typeof localStorage === "undefined" ? null : localStorage.getItem(key);
  // An explicit choice always wins; the default only applies to a reader who has not made one.
  const mode = ref<ViewMode>(stored === "cards" || stored === "table" ? stored : (fallback ?? defaultMode()));

  watch(mode, (value) => {
    try {
      localStorage.setItem(key, value);
    } catch {
      // A console in a locked-down browser still has to render; the preference is a nicety.
    }
  });

  return mode;
}
