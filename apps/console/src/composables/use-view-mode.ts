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

export function useViewMode(storageKey: string, fallback: ViewMode = "table") {
  const key = KEY_PREFIX + storageKey;
  const stored = typeof localStorage === "undefined" ? null : localStorage.getItem(key);
  const mode = ref<ViewMode>(stored === "cards" || stored === "table" ? stored : fallback);

  watch(mode, (value) => {
    try {
      localStorage.setItem(key, value);
    } catch {
      // A console in a locked-down browser still has to render; the preference is a nicety.
    }
  });

  return mode;
}
